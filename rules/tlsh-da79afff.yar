rule Sightlines_tlsh_da79afff_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-da79afff"
        date = "2026-12-20"
        campaign = "tlsh-da79afff"
        family = "mirai"
        hash = "6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-da79afff.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" ascii
        $s1 = "am startservice -n %s/%s >/dev/null 2>&1; am start-foreground-service -n %s/%s >/dev/null 2>&1" ascii
        $s2 = "Cache-Control: no-cache, no-store, must-revalidate" ascii
        $s3 = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" ascii
        $s4 = "udpplain: setup alloc failed (%u targets)" ascii
        $s5 = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" ascii
        $s6 = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13" ascii
        $s7 = "PUSH attempt=%u sport=%u seq=%u due=%llu cnt=%u" ascii
        $s8 = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5" ascii
        $s9 = "udp: batch alloc failed (%d slots, %dB)" ascii
        $s10 = "POP i=%u attempt=%u sport=%u seq=%u due=%llu now=%llu cnt=%u" ascii
        $s11 = "@reboot %s persist >/dev/null 2>&1 %s" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
