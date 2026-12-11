rule Sightlines_tlsh_5d69c825_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-5d69c825"
        date = "2026-12-07"
        campaign = "tlsh-5d69c825"
        family = "mirai"
        hash = "126a09df4a51b3947aa125ba18e1a90711cb4cda5d1cb963d9e034afc1fb0eff"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-5d69c825.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<?xml version=\"1.0\"?><SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\"><" ascii
        $s1 = "POST /cgi-bin/supervisor/CloudSetup.cgi?exefile=%3Btrue HTTP/1.0" ascii
        $s2 = "GET /index.php?s=/index/\\think\\app/invokefunction&function=call_user_func_array&vars[0]=system&vars[" ascii
        $s3 = "GET /cgi-bin/nas_sharing.cgi?user=messagebus&passwd=&cmd=15&system=aWQ= HTTP/1.0" ascii
        $s4 = "SOAP-ENV:Body><u:SetNTPServers xmlns:u=\"urn:dslforum-org:service:Time:1\"><NewNTPServer1>" ascii
        $s5 = "=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org" ascii
        $s6 = "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"" ascii
        $s7 = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle" ascii
        $s8 = "y><SetParameterValues xmlns=\"urn:dslforum-org:service:Time:1\"><ParameterList soap:arrayType=\"cwmp:Pa" ascii
        $s9 = "Authorization: Basic bWVzc2FnZWJ1czpibGFuaw==" ascii
        $s10 = "ppingDescription><NewLeaseDuration>0</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>" ascii
        $s11 = "    chmod 0755 \"$DAEMON_PATH\" 2>/dev/null" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
