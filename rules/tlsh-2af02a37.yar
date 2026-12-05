rule Sightlines_tlsh_2af02a37_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2af02a37"
        date = "2026-11-28"
        campaign = "tlsh-2af02a37"
        family = "mirai"
        hash = "0eb01c39fc777e58a5522d35a5b4c8f1eb1a0108b21d94abea1dc68839ee885b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2af02a37.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "traceAddr=%%3A%%3A1&trys=3&timeout=30&datasize=%s&maxhop=1&wanif=65535&go=+Go&submit-url=%%2Ftracert" ascii
        $s1 = "pingAddr=%s&wanif=65535&go=+Ping&submit-url=%%2Fping6.asp" ascii
        $s2 = "GET /boaform/adminformLogout//boaform/admin/login.asp HTTP/1.0" ascii
        $s3 = "/bin/busybox chmod +x .d; ./.d; ./dvrHelper selfrep" ascii
        $s4 = "POST /boaform/adminformLogout//boaform/admin/formSaveConfig HTTP/1.0" ascii
        $s5 = "submit-url=%%2Fsyscmd.asp&sysCmd=%s&save=&adsldbg=0" ascii
        $s6 = " -r tftp.sh -l- | sh;/bin/busybox ftpget " ascii
        $s7 = "/wget.sh -O- | sh;/bin/busybox tftp -g " ascii
        $s8 = " ftpget.sh ftpget.sh && sh ftpget.sh;curl http://" ascii
        $s9 = "/boaform/adminformLogout//boaform/admin/formTracert6" ascii
        $s10 = "/boaform/adminformLogout//boaform/admin/formSysCmd" ascii
        $s11 = "0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 5 of them
}
