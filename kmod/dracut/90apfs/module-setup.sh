#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only

check() {
    require_binaries mount.apfs || return 1

    if [[ $hostonly ]]; then
        local _fs
        for _fs in "${host_fs_types[@]}"; do
            [[ $_fs == apfs ]] && return 0
        done
        return 255
    fi

    return 0
}

depends() {
    echo 'systemd'
    return 0
}

installkernel() {
    hostonly='' instmods apfs apple_sep xts aes
}

install() {
    inst_binary "$(command -v mount.apfs)" /usr/sbin/mount.apfs
    inst_multiple -o systemd-ask-password
}
