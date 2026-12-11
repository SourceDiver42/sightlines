rule Sightlines_tlsh_e9e808fb_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e9e808fb"
        date = "2026-12-10"
        campaign = "tlsh-e9e808fb"
        family = ""
        hash = "31a0dda5ec22d7b552f239472f49fe2b77bd5507ca51841b5d5f4e623b384972"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e9e808fb.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\explorer\\Advanced\\Folder\\Hidden\\SHOWALL" ascii
        $s1 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SvcHost" wide
        $s2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Applets" ascii
        $s3 = "oap.org/soap/encoding/\"><s:Body><m:%s xmlns:m=\"%s\"></m:%s></s:Body></s:Envelope>" ascii
        $s4 = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmls" ascii
        $s5 = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1" ascii
        $s6 = "urn:schemas-upnp-org:service:WANIPConnection:1" ascii
        $s7 = "urn:schemas-upnp-org:service:WANPPPConnection:1" ascii
        $s8 = "urn:schemas-upnp-org:device:InternetGatewayDevice:1" ascii
        $s9 = "%SystemRoot%\\system32\\svchost.exe -k " wide
        $s10 = "http://www.whatsmyipaddress.com" ascii
        $s11 = "User-Agent: POSIX, UPnP/1.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
