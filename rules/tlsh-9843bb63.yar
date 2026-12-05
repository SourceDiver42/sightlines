rule Sightlines_tlsh_9843bb63_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9843bb63"
        date = "2026-12-04"
        campaign = "tlsh-9843bb63"
        family = ""
        hash = "3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9843bb63.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "        armv7*|armv7l*|armv8l*|armv8-compat)  BIN_NAME=\"kworkerd-blkcg\" ;;" ascii
        $s1 = "        mipsel|mips32el|mips64el|mips64r2el)  BIN_NAME=\"kworkerd-rcu\" ;;" ascii
        $s2 = "        aarch64|arm64|armv8|armv8a|armv9*)    BIN_NAME=\"kworkerd-blkcg\" ;;" ascii
        $s3 = "# Self-delete: skip if $0 is a shell binary (piped via wget | /bin/sh)." ascii
        $s4 = "            if is_le; then BIN_NAME=\"kworkerd-rcu\"; else BIN_NAME=\"kworkerd-netns-rt\"; fi ;;" ascii
        $s5 = "        ppc|powerpc|ppc32|ppc64|ppc64le)      BIN_NAME=\"kworkerd-writeback\" ;;" ascii
        $s6 = "            if is_le; then BIN_NAME=\"kworkerd-rcu\"; else BIN_NAME=\"kworkerd-netns\"; fi ;;" ascii
        $s7 = "# A stale binary that crashes before self-delete would loop forever." ascii
        $s8 = "    for dir in /dev/shm /tmp /var/system /mnt /var/tmp /run /dev; do" ascii
        $s9 = " if persistence triggered, the bot is dead." ascii
        $s10 = "WRITABLE_DIR=$(find_writable_dir)" ascii
        $s11 = "    sh|bash|ash|dash|busybox|zsh|ksh) ;;" ascii
    condition:
        filesize < 1048576 and 12 of them
}
