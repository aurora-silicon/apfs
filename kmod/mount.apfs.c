// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/mount.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PASSWORD_MAX 1024
#define PASSWORD_ATTEMPTS 3
#define READY_RETRIES 120
#define READY_RETRY_NS 250000000L

static const char *find_systemd_ask_password(void)
{
	static const char *const paths[] = {
		"/usr/bin/systemd-ask-password",
		"/bin/systemd-ask-password",
		"/run/current-system/sw/bin/systemd-ask-password",
	};
	size_t i;

	for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		if (access(paths[i], X_OK) == 0)
			return paths[i];
	}
	return NULL;
}

static bool is_userspace_option(const char *option)
{
	return !strcmp(option, "defaults") || !strcmp(option, "remount") ||
	       !strcmp(option, "auto") || !strcmp(option, "noauto") ||
	       !strcmp(option, "nofail") || !strcmp(option, "fail") ||
	       !strcmp(option, "_netdev") || !strcmp(option, "user") ||
	       !strcmp(option, "nouser") || !strcmp(option, "users") ||
	       !strcmp(option, "owner") || !strcmp(option, "group") ||
	       !strcmp(option, "async") || !strcmp(option, "seclabel") ||
	       !strncmp(option, "x-", 2) || !strncmp(option, "comment=", 8);
}

static int syscall_fsopen(const char *name, unsigned int flags)
{
	return syscall(SYS_fsopen, name, flags);
}

static int syscall_fspick(int dfd, const char *path, unsigned int flags)
{
	return syscall(SYS_fspick, dfd, path, flags);
}

static int syscall_fsconfig(int fd, unsigned int command, const char *key,
			    const void *value, int aux)
{
	return syscall(SYS_fsconfig, fd, command, key, value, aux);
}

static int syscall_fsmount(int fd, unsigned int flags,
			   unsigned int attributes)
{
	return syscall(SYS_fsmount, fd, flags, attributes);
}

static int syscall_move_mount(int from, const char *from_path, int to,
			      const char *to_path, unsigned int flags)
{
	return syscall(SYS_move_mount, from, from_path, to, to_path, flags);
}

static int syscall_mount_setattr(int dfd, const char *path, unsigned int flags,
				 struct mount_attr *attr, size_t size)
{
	return syscall(SYS_mount_setattr, dfd, path, flags, attr, size);
}

static bool has_remount_option(const char *options)
{
	const char *p = options;

	if (!options)
		return false;
	while (*p) {
		const char *end = strchr(p, ',');
		size_t len = end ? (size_t)(end - p) : strlen(p);

		if (len == 7 && !memcmp(p, "remount", 7))
			return true;
		if (!end)
			break;
		p = end + 1;
	}
	return false;
}

static int configure_options(int fsfd, const char *options,
			     unsigned int *attr_set, unsigned int *attr_clr)
{
	char *copy, *option, *save = NULL;
	int err = 0;

	if (!options || !*options)
		return 0;
	copy = strdup(options);
	if (!copy)
		return -1;
	for (option = strtok_r(copy, ",", &save); option;
	     option = strtok_r(NULL, ",", &save)) {
		char *value = strchr(option, '=');

		if (is_userspace_option(option))
			continue;
		if (!strcmp(option, "rw")) {
			*attr_set &= ~MOUNT_ATTR_RDONLY;
			*attr_clr |= MOUNT_ATTR_RDONLY;
			if (syscall_fsconfig(fsfd, FSCONFIG_SET_FLAG, "rw",
					     NULL, 0) < 0) {
				err = -1;
				break;
			}
			continue;
		}
		/* Read-only is the superblock's to know, not only the mount's. */
		if (!strcmp(option, "ro")) {
			*attr_set |= MOUNT_ATTR_RDONLY;
			*attr_clr &= ~MOUNT_ATTR_RDONLY;
			if (syscall_fsconfig(fsfd, FSCONFIG_SET_FLAG, "ro", NULL,
					     0) < 0) {
				err = -1;
				break;
			}
			continue;
		}
		if (!strcmp(option, "nosuid")) {
			*attr_set |= MOUNT_ATTR_NOSUID;
			*attr_clr &= ~MOUNT_ATTR_NOSUID;
			continue;
		}
		if (!strcmp(option, "suid")) {
			*attr_set &= ~MOUNT_ATTR_NOSUID;
			*attr_clr |= MOUNT_ATTR_NOSUID;
			continue;
		}
		if (!strcmp(option, "nodev")) {
			*attr_set |= MOUNT_ATTR_NODEV;
			*attr_clr &= ~MOUNT_ATTR_NODEV;
			continue;
		}
		if (!strcmp(option, "dev")) {
			*attr_set &= ~MOUNT_ATTR_NODEV;
			*attr_clr |= MOUNT_ATTR_NODEV;
			continue;
		}
		if (!strcmp(option, "noexec")) {
			*attr_set |= MOUNT_ATTR_NOEXEC;
			*attr_clr &= ~MOUNT_ATTR_NOEXEC;
			continue;
		}
		if (!strcmp(option, "exec")) {
			*attr_set &= ~MOUNT_ATTR_NOEXEC;
			*attr_clr |= MOUNT_ATTR_NOEXEC;
			continue;
		}
		if (!strcmp(option, "relatime")) {
			*attr_set = (*attr_set & ~MOUNT_ATTR__ATIME) |
				    MOUNT_ATTR_RELATIME;
			*attr_clr |= MOUNT_ATTR__ATIME;
			continue;
		}
		if (!strcmp(option, "noatime")) {
			*attr_set = (*attr_set & ~MOUNT_ATTR__ATIME) |
				    MOUNT_ATTR_NOATIME;
			*attr_clr |= MOUNT_ATTR__ATIME;
			continue;
		}
		if (!strcmp(option, "strictatime")) {
			*attr_set = (*attr_set & ~MOUNT_ATTR__ATIME) |
				    MOUNT_ATTR_STRICTATIME;
			*attr_clr |= MOUNT_ATTR__ATIME;
			continue;
		}
		if (!strcmp(option, "nodiratime")) {
			*attr_set |= MOUNT_ATTR_NODIRATIME;
			*attr_clr &= ~MOUNT_ATTR_NODIRATIME;
			continue;
		}
		if (!strcmp(option, "diratime")) {
			*attr_set &= ~MOUNT_ATTR_NODIRATIME;
			*attr_clr |= MOUNT_ATTR_NODIRATIME;
			continue;
		}
		if (value) {
			*value++ = '\0';
			if (syscall_fsconfig(fsfd, FSCONFIG_SET_STRING, option,
					     value, 0) < 0) {
				err = -1;
				break;
			}
		} else if (syscall_fsconfig(fsfd, FSCONFIG_SET_FLAG, option,
					    NULL, 0) < 0) {
			err = -1;
			break;
		}
	}
	free(copy);
	return err;
}

static int remount_once(const char *target, const char *options)
{
	unsigned int attr_set = 0, attr_clr = 0;
	struct mount_attr attr = {};
	int fsfd, saved;

	fsfd = syscall_fspick(AT_FDCWD, target, FSPICK_CLOEXEC);
	if (fsfd < 0)
		return -1;
	if (configure_options(fsfd, options, &attr_set, &attr_clr) < 0)
		goto fail;
	if (syscall_fsconfig(fsfd, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0) < 0)
		goto fail;
	close(fsfd);
	fsfd = -1;
	if (attr_set || attr_clr) {
		attr.attr_set = attr_set;
		attr.attr_clr = attr_clr;
		if (syscall_mount_setattr(AT_FDCWD, target, 0, &attr,
					  sizeof(attr)) < 0)
			return -1;
	}
	return 0;
fail:
	saved = errno;
	if (fsfd >= 0)
		close(fsfd);
	errno = saved;
	return -1;
}

static int mount_once(const char *source, const char *target,
		      const char *options, int passphrase_fd)
{
	unsigned int attr_set = 0, attr_clr = 0;
	int fsfd = -1, mountfd = -1, saved;

	fsfd = syscall_fsopen("apfs", FSOPEN_CLOEXEC);
	if (fsfd < 0)
		return -1;
	if (syscall_fsconfig(fsfd, FSCONFIG_SET_STRING, "source", source, 0) < 0 ||
	    configure_options(fsfd, options, &attr_set, &attr_clr) < 0)
		goto fail;
	if (passphrase_fd >= 0 &&
	    syscall_fsconfig(fsfd, FSCONFIG_SET_FD, "passphrase_fd", NULL,
			     passphrase_fd) < 0)
		goto fail;
	if (syscall_fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0)
		goto fail;
	mountfd = syscall_fsmount(fsfd, FSMOUNT_CLOEXEC, attr_set);
	if (mountfd < 0)
		goto fail;
	if (syscall_move_mount(mountfd, "", AT_FDCWD, target,
			       MOVE_MOUNT_F_EMPTY_PATH) < 0)
		goto fail;
	close(mountfd);
	close(fsfd);
	return 0;
fail:
	saved = errno;
	if (mountfd >= 0)
		close(mountfd);
	close(fsfd);
	errno = saved;
	return -1;
}

static int mount_when_ready(const char *source, const char *target,
			    const char *options, int passphrase_fd)
{
	const struct timespec delay = { .tv_nsec = READY_RETRY_NS };
	int attempt;

	for (attempt = 0; attempt < READY_RETRIES; attempt++) {
		if (mount_once(source, target, options, passphrase_fd) == 0)
			return 0;
		if (errno != EAGAIN)
			return -1;
		while (nanosleep(&delay, NULL) < 0 && errno == EINTR)
			;
	}
	errno = EAGAIN;
	return -1;
}

static int write_all(int fd, const char *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = write(fd, buf, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		buf += n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_passphrase_tty(const char *path,
			       char password[PASSWORD_MAX + 1], size_t *length)
{
	sigset_t blocked, old_mask;
	struct termios old_term, term;
	bool term_changed = false, got_any = false, overflow = false;
	size_t total = 0;
	int fd, err = -1, saved;

	fd = open(path, O_RDWR | O_CLOEXEC | O_NOCTTY);
	if (fd < 0)
		return -1;
	if (mlock(password, PASSWORD_MAX + 1) < 0)
		goto out;
	sigemptyset(&blocked);
	sigaddset(&blocked, SIGINT);
	sigaddset(&blocked, SIGTERM);
	sigaddset(&blocked, SIGHUP);
	sigaddset(&blocked, SIGQUIT);
	if (sigprocmask(SIG_BLOCK, &blocked, &old_mask) < 0)
		goto unlock;
	if (tcgetattr(fd, &old_term) < 0)
		goto restore_mask;
	term = old_term;
	term.c_lflag &= ~(ECHO | ECHONL);
	if (tcsetattr(fd, TCSAFLUSH, &term) < 0)
		goto restore_mask;
	term_changed = true;
	if (write_all(fd, "APFS password: ", 15) < 0)
		goto restore_term;
	for (;;) {
		char ch = 0;
		ssize_t n = read(fd, &ch, 1);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			goto restore_term;
		}
		if (n == 0)
			break;
		got_any = true;
		if (ch == '\n') {
			explicit_bzero(&ch, sizeof(ch));
			break;
		}
		if (total < PASSWORD_MAX)
			password[total++] = ch;
		else
			overflow = true;
		explicit_bzero(&ch, sizeof(ch));
	}
	if (!got_any) {
		errno = EIO;
		goto restore_term;
	}
	if (overflow) {
		errno = EOVERFLOW;
		goto restore_term;
	}
	password[total] = '\0';
	if (!total) {
		errno = EINVAL;
		goto restore_term;
	}
	*length = total;
	err = 0;
restore_term:
	saved = errno;
	if (term_changed) {
		tcsetattr(fd, TCSAFLUSH, &old_term);
		(void)write_all(fd, "\n", 1);
	}
	errno = saved;
restore_mask:
	saved = errno;
	sigprocmask(SIG_SETMASK, &old_mask, NULL);
	errno = saved;
unlock:
	if (err) {
		saved = errno;
		explicit_bzero(password, PASSWORD_MAX + 1);
		munlock(password, PASSWORD_MAX + 1);
		errno = saved;
	}
out:
	saved = errno;
	close(fd);
	errno = saved;
	return err;
}

static int read_passphrase_fd(int fd, char password[PASSWORD_MAX + 1],
			      size_t *length)
{
	size_t total = 0;
	int saved;

	if (mlock(password, PASSWORD_MAX + 1) < 0)
		return -1;
	/* Match kernel_read(..., &pos = 0) on seekable files; ignore ESPIPE on pipes. */
	if (lseek(fd, 0, SEEK_SET) < 0 && errno != ESPIPE) {
		saved = errno;
		goto unlock;
	}
	for (;;) {
		ssize_t n = read(fd, password + total,
				 (PASSWORD_MAX + 1) - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			saved = errno;
			goto unlock;
		}
		if (n == 0)
			break;
		total += (size_t)n;
		if (total > PASSWORD_MAX) {
			saved = EINVAL;
			goto unlock;
		}
	}
	if (!total) {
		saved = EINVAL;
		goto unlock;
	}
	password[total] = '\0';
	*length = total;
	return 0;
unlock:
	explicit_bzero(password, PASSWORD_MAX + 1);
	munlock(password, PASSWORD_MAX + 1);
	errno = saved;
	return -1;
}

static int read_passphrase_systemd(const char *ask_password, const char *source,
				   char password[PASSWORD_MAX + 1],
				   size_t *length)
{
	char prompt[256];
	int fds[2];
	pid_t pid;
	ssize_t n;
	size_t total = 0;
	int status = 0, saved;
	bool overflow = false;

	if (mlock(password, PASSWORD_MAX + 1) < 0)
		return -1;
	if (pipe2(fds, O_CLOEXEC) < 0)
		goto unlock;
	snprintf(prompt, sizeof(prompt), "APFS password for %s:", source);
	pid = fork();
	if (pid < 0) {
		saved = errno;
		close(fds[0]);
		close(fds[1]);
		errno = saved;
		goto unlock;
	}
	if (pid == 0) {
		char *argv[] = {
			"systemd-ask-password",
			"--id=apfs",
			prompt,
			NULL,
		};
		int devnull = open("/dev/null", O_RDONLY);

		if (devnull >= 0) {
			if (devnull != STDIN_FILENO) {
				if (dup2(devnull, STDIN_FILENO) < 0)
					_exit(127);
				close(devnull);
			}
		}
		if (fds[1] == STDOUT_FILENO) {
			if (fcntl(fds[1], F_SETFD, 0) < 0)
				_exit(127);
		} else {
			if (dup2(fds[1], STDOUT_FILENO) < 0)
				_exit(127);
			close(fds[1]);
		}
		if (fds[0] != STDIN_FILENO && fds[0] != STDOUT_FILENO)
			close(fds[0]);
		execv(ask_password, argv);
		_exit(127);
	}
	close(fds[1]);
	for (;;) {
		char discard[64];

		if (total < PASSWORD_MAX + 1)
			n = read(fds[0], password + total,
				 PASSWORD_MAX + 1 - total);
		else
			n = read(fds[0], discard, sizeof(discard));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			saved = errno;
			close(fds[0]);
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
				;
			errno = saved;
			goto unlock;
		}
		if (n == 0)
			break;
		if (total < PASSWORD_MAX + 1)
			total += (size_t)n;
		else {
			explicit_bzero(discard, sizeof(discard));
			overflow = true;
		}
	}
	close(fds[0]);
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			goto unlock;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		errno = ECANCELED;
		goto unlock;
	}
	if (total > 0 && password[total - 1] == '\n')
		total--;
	if (overflow || total > PASSWORD_MAX) {
		errno = EOVERFLOW;
		goto unlock;
	}
	if (!total) {
		errno = EINVAL;
		goto unlock;
	}
	password[total] = '\0';
	*length = total;
	return 0;
unlock:
	saved = errno;
	explicit_bzero(password, PASSWORD_MAX + 1);
	munlock(password, PASSWORD_MAX + 1);
	errno = saved;
	return -1;
}

static int read_passphrase(const char *source, char password[PASSWORD_MAX + 1],
			   size_t *length)
{
	const char *ask_password;

	if (read_passphrase_tty("/dev/tty", password, length) == 0)
		return 0;
	if (errno != ENXIO)
		return -1;
	ask_password = find_systemd_ask_password();
	if (access("/run/systemd/system", F_OK) == 0 && ask_password)
		return read_passphrase_systemd(ask_password, source, password, length);
	return read_passphrase_tty("/dev/console", password, length);
}

struct passphrase_file {
	int fd;
	void *mapping;
	size_t length;
};

static void wipe_passphrase(char password[PASSWORD_MAX + 1], bool *locked)
{
	explicit_bzero(password, PASSWORD_MAX + 1);
	if (*locked) {
		munlock(password, PASSWORD_MAX + 1);
		*locked = false;
	}
}

static void passphrase_file_close(struct passphrase_file *file)
{
	if (file->mapping != MAP_FAILED) {
		explicit_bzero(file->mapping, file->length);
		munlock(file->mapping, file->length);
		munmap(file->mapping, file->length);
		file->mapping = MAP_FAILED;
	}
	if (file->fd >= 0) {
		close(file->fd);
		file->fd = -1;
	}
}

static int passphrase_memfd(const char *password, size_t length,
			    struct passphrase_file *file)
{
	int saved;

	file->fd = syscall(SYS_memfd_create, "apfs-passphrase",
			   MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (file->fd < 0)
		return -1;
	if (ftruncate(file->fd, length) < 0)
		goto fail;
	file->mapping = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED,
			     file->fd, 0);
	if (file->mapping == MAP_FAILED)
		goto fail;
	file->length = length;
	if (mlock(file->mapping, length) < 0 ||
	    madvise(file->mapping, length, MADV_DONTDUMP) < 0)
		goto fail;
	memcpy(file->mapping, password, length);
	if (fcntl(file->fd, F_ADD_SEALS,
		  F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW) < 0) {
		goto fail;
	}
	return 0;
fail:
	saved = errno;
	passphrase_file_close(file);
	errno = saved;
	return -1;
}

static int append_options(char **options, const char *extra)
{
	size_t cur_len, add_len;
	char *joined;

	if (!extra || !*extra)
		return 0;
	if (!*options) {
		*options = strdup(extra);
		return *options ? 0 : -1;
	}
	cur_len = strlen(*options);
	add_len = strlen(extra);
	if (cur_len > SIZE_MAX - add_len - 2) {
		errno = ENOMEM;
		return -1;
	}
	joined = realloc(*options, cur_len + 1 + add_len + 1);
	if (!joined)
		return -1;
	joined[cur_len] = ',';
	memcpy(joined + cur_len + 1, extra, add_len + 1);
	*options = joined;
	return 0;
}

int main(int argc, char **argv)
{
	char password[PASSWORD_MAX + 1] = {};
	const char *source, *target;
	char *options = NULL;
	struct passphrase_file passphrase = {
		.fd = -1,
		.mapping = MAP_FAILED,
	};
	size_t password_len = 0;
	bool password_locked = false;
	int i, attempt, passphrase_fd = -1, saved, ret = 1;

	if (argc < 3) {
		fprintf(stderr,
			"usage: mount.apfs device directory [-o options] [--passphrase-fd fd]\n");
		return 2;
	}
	source = argv[1];
	target = argv[2];
	for (i = 3; i < argc; i++) {
		if (!strcmp(argv[i], "-r")) {
			if (append_options(&options, "ro") < 0) {
				fprintf(stderr, "mount.apfs: %s\n", strerror(errno));
				free(options);
				return 1;
			}
		} else if (!strcmp(argv[i], "-w")) {
			if (append_options(&options, "rw") < 0) {
				fprintf(stderr, "mount.apfs: %s\n", strerror(errno));
				free(options);
				return 1;
			}
		} else if (!strcmp(argv[i], "-o")) {
			if (i + 1 >= argc) {
				fprintf(stderr, "mount.apfs: -o requires an argument\n");
				free(options);
				return 2;
			}
			if (append_options(&options, argv[++i]) < 0) {
				fprintf(stderr, "mount.apfs: %s\n", strerror(errno));
				free(options);
				return 1;
			}
		} else if (!strcmp(argv[i], "--passphrase-fd")) {
			const char *arg;
			char *end;
			long value;

			if (i + 1 >= argc) {
				fprintf(stderr,
					"mount.apfs: --passphrase-fd requires an argument\n");
				free(options);
				return 2;
			}
			arg = argv[++i];
			errno = 0;
			value = strtol(arg, &end, 10);
			if (errno || end == arg || *end || value < 0 || value > INT_MAX) {
				fprintf(stderr, "mount.apfs: invalid passphrase fd\n");
				free(options);
				return 2;
			}
			passphrase_fd = (int)value;
		}
	}
	if (has_remount_option(options)) {
		if (passphrase_fd >= 0) {
			fprintf(stderr,
				"mount.apfs: --passphrase-fd cannot be used with remount\n");
			free(options);
			return 2;
		}
		if (remount_once(target, options) == 0) {
			free(options);
			return 0;
		}
		fprintf(stderr, "mount.apfs: %s\n", strerror(errno));
		free(options);
		return 1;
	}
	if (passphrase_fd >= 0) {
		/*
		 * Verify and buffer the caller's fd into a sealed memfd before
		 * fsopen() so pipes/FIFOs survive EAGAIN retries in
		 * mount_when_ready() and cannot collide with newly opened fds.
		 */
		if (fcntl(passphrase_fd, F_GETFL) < 0) {
			fprintf(stderr, "mount.apfs: passphrase fd %d: %s\n",
				passphrase_fd, strerror(errno));
			free(options);
			return 1;
		}
		if (read_passphrase_fd(passphrase_fd, password, &password_len) < 0)
			goto fail;
		password_locked = true;
		if (passphrase_memfd(password, password_len, &passphrase) < 0)
			goto fail;
		wipe_passphrase(password, &password_locked);
		if (mount_when_ready(source, target, options, passphrase.fd) == 0) {
			ret = 0;
			goto out;
		}
		goto fail;
	}
	if (mount_when_ready(source, target, options, -1) == 0) {
		ret = 0;
		goto out;
	}
	if (errno != ENOKEY)
		goto fail;
	for (attempt = 0; attempt < PASSWORD_ATTEMPTS; attempt++) {
		if (read_passphrase(source, password, &password_len) < 0)
			goto fail;
		password_locked = true;
		if (passphrase_memfd(password, password_len, &passphrase) < 0)
			goto fail;
		wipe_passphrase(password, &password_locked);
		if (mount_when_ready(source, target, options, passphrase.fd) == 0) {
			ret = 0;
			goto out;
		}
		saved = errno;
		passphrase_file_close(&passphrase);
		if (saved != EACCES || attempt + 1 == PASSWORD_ATTEMPTS) {
			errno = saved;
			goto fail;
		}
		fprintf(stderr, "mount.apfs: %s\n", strerror(saved));
	}
fail:
	saved = errno;
	fprintf(stderr, "mount.apfs: %s\n", strerror(saved));
out:
	passphrase_file_close(&passphrase);
	wipe_passphrase(password, &password_locked);
	free(options);
	return ret;
}
