rule Sightlines_host_192ff5f6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-192ff5f6"
        date = "2026-12-24"
        campaign = "host-192ff5f6"
        family = ""
        hash = "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-192ff5f6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "export BOT_C2=$C2 BOT_SECRET=test-secret-123 BOT_DOMAINS=$C2HOST BOT_KEY=''" ascii
        $s1 = "LOOP='while true; do \"$B\" --foreground --log /tmp/.sysupd.log; sleep 30; done'" ascii
        $s2 = "if command -v pkill >/dev/null 2>&1; then" ascii
        $s3 = "if command -v setsid >/dev/null 2>&1; then" ascii
        $s4 = "for d in /tmp /dev/shm /var/tmp; do" ascii
        $s5 = "A=$(uname -m 2>/dev/null)" ascii
        $s6 = "  aarch64|arm64) A=arm64 ;;" ascii
        $s7 = "  x86_64|amd64) A=amd64 ;;" ascii
        $s8 = "  armv7l|armv7) A=armv7 ;;" ascii
        $s9 = "  mips64|mips) A=mips ;;" ascii
        $s10 = "  riscv64) A=riscv64 ;;" ascii
        $s11 = "  mipsel) A=mipsle ;;" ascii
    condition:
        filesize < 1048576 and 7 of them
}
