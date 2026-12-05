rule Sightlines_c2_3c4833d4_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-3c4833d4"
        date = "2026-11-24"
        campaign = "c2-3c4833d4"
        family = "mirai"
        hash = "1d48fe08ea5ba348f168048d9585918ec4a47b80fa0366b0f3b2694d29dde964"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-3c4833d4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/bin/busybox chmod +x .d; ./.d; ./dvrHelper selfrep" ascii
        $s1 = " -r tftp.sh -l- | sh;/bin/busybox ftpget " ascii
        $s2 = "GET /speedtest-servers-static.php HTTP/1.1" ascii
        $s3 = "/wget.sh -O- | sh;/bin/busybox tftp -g " ascii
        $s4 = " ftpget.sh ftpget.sh && sh ftpget.sh;curl http://" ascii
        $s5 = "0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe" ascii
        $s6 = "GET /speedtest/latency.txt HTTP/1.1" ascii
        $s7 = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e" ascii
        $s8 = "\"\\x2F\\x2A\\x3B\\x20\\x64\\x6F\\x0A\\x20\\x20\\x20\\x20\\x70\\x69\\x64\\x3D\\x24\\x7B\\x70\\x72\\x6F\\x63\\x5F\\x64\\x69\\x7" ascii
        $s9 = "\"\\x78\\x65\\x22\\x20\\x32\\x3E\\x20\\x2F\\x64\\x65\\x76\\x2F\\x6E\\x75\\x6C\\x6C\\x29\\x0A\\x0A\\x20\\x20\\x20\\x20\\x69\\x6" ascii
        $s10 = "\"\\x23\\x21\\x2F\\x62\\x69\\x6E\\x2F\\x73\\x68\\x0A\\x0A\\x66\\x6F\\x72\\x20\\x70\\x72\\x6F\\x63\\x5F\\x64\\x69\\x72\\x20\\x6" ascii
        $s11 = "\"\\x73\\x75\\x6C\\x74\\x22\\x20\\x21\\x3D\\x20\\x22\\x24\\x7B\\x72\\x65\\x73\\x75\\x6C\\x74\\x25\\x28\\x64\\x65\\x6C\\x65\\x7" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
