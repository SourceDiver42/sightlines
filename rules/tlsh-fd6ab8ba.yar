rule Sightlines_tlsh_fd6ab8ba_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fd6ab8ba"
        date = "2026-12-04"
        campaign = "tlsh-fd6ab8ba"
        family = "mirai"
        hash = "59b6e68de8a1d0ad7d4a3ced81a5676eb2b4dd9fbce5ad57129f38441bc852e2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fd6ab8ba.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/bin/busybox chmod +x .d; ./.d; ./.rrfxd telnet" ascii
        $s1 = " -r tftp.sh -l- | sh;/bin/busybox ftpget " ascii
        $s2 = "/wget.sh -O- | sh;/bin/busybox tftp -g " ascii
        $s3 = " ftpget.sh ftpget.sh && sh ftpget.sh;curl http://" ascii
        $s4 = "/bin/busybox wget http://" ascii
        $s5 = "/bin/busybox echo -ne " ascii
        $s6 = "/bin/busybox echo > " ascii
        $s7 = "MomGetTheCamera!" ascii
        $s8 = "User-Agent: Wget" ascii
        $s9 = "TJ2100Npassword" ascii
        $s10 = "vertex25ektks123" ascii
        $s11 = "Alphanetworks" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
