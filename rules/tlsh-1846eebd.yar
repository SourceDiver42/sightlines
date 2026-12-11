rule Sightlines_tlsh_1846eebd_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1846eebd"
        date = "2026-12-07"
        campaign = "tlsh-1846eebd"
        family = "mirai"
        hash = "204a5a74e5701eb04dcbade0b639c8508748b4064756fbba3860c54d0571f9cd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1846eebd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "mHoIJPqGRSTUVWXL\\s]Yrp|{nzt[D&'()*+,-./0123456789:;<=@A%$FuvwxyE}~l" ascii
        $s1 = "<?xml version=\"1.0\"?><SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\"><" ascii
        $s2 = "POST /cgi-bin/supervisor/CloudSetup.cgi?exefile=%3Btrue HTTP/1.0" ascii
        $s3 = "GET /index.php?s=/index/\\think\\app/invokefunction&function=call_user_func_array&vars[0]=system&vars[" ascii
        $s4 = "GET /cgi-bin/nas_sharing.cgi?user=messagebus&passwd=&cmd=15&system=aWQ= HTTP/1.0" ascii
        $s5 = "SOAP-ENV:Body><u:SetNTPServers xmlns:u=\"urn:dslforum-org:service:Time:1\"><NewNTPServer1>" ascii
        $s6 = "=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org" ascii
        $s7 = "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"" ascii
        $s8 = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle" ascii
        $s9 = "y><SetParameterValues xmlns=\"urn:dslforum-org:service:Time:1\"><ParameterList soap:arrayType=\"cwmp:Pa" ascii
        $s10 = "Authorization: Basic bWVzc2FnZWJ1czpibGFuaw==" ascii
        $s11 = "ppingDescription><NewLeaseDuration>0</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
