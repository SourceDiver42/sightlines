rule Sightlines_tlsh_b712cf68_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b712cf68"
        date = "2026-11-28"
        campaign = "tlsh-b712cf68"
        family = "mirai"
        hash = "0f46c1fd38b978bb082bb8163a8daac097730f0fee8c3439cc8f44430f05c90d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b712cf68.json"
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
        $s11 = "/boaform/adminformLogout//boaform/admin/formPing6" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
