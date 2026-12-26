rule Sightlines_c2_00543717_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-00543717"
        date = "2026-11-05"
        campaign = "c2-00543717"
        family = "mirai"
        hash = "2c44fa04b3d4f81680a832951bd57be8173757fb84a38cddd6d6327621a6e88c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-00543717.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ce:WANPPPConnection:1\"><NewStatusURL>$(/bin/busybox wget -g 20.196.148.40 -l /tmp/.oxy -r /MMaaRRiiO" ascii
        $s1 = "e3569d75ee30\", uri=\"/ctrlt/DeviceUpgrade_1\", response=\"3612f843a42db38f48f59d2a3597e19c\", algorithm=" ascii
        $s2 = "tatusURL><NewDownloadURL>$(echo HUAWEIUPNP)</NewDownloadURL></u:Upgrade></s:Body></s:Envelope>" ascii
        $s3 = "Authorization: Digest username=\"dslf-config\", realm=\"HuaweiHomeGateway\", nonce=\"88645cefb1f9ede0e336" ascii
        $s4 = "e=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:Upgrade xmlns:u=\"urn:schemas-upnp-org:servi" ascii
        $s5 = "<?xml version=\"1.0\" ?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyl" ascii
        $s6 = "Hjjly}3)}lq}&a}de%hyye`jh}`fg&qa}de\"qde%hyye`jh}`fg&qde2x49'0%`dhnl&~lky%#&#2x49'1" ascii
        $s7 = "Jfg}lg}$]pyl3)hyye`jh}`fg&q$~~~$of{d$|{elgjfmlm" ascii
        $s8 = "\"MD5\", qop=\"auth\", nc=00000001, cnonce=\"248d1a2560100669\"" ascii
        $s9 = "POST /ctrlt/DeviceUpgrade_1 HTTP/1.1" ascii
        $s10 = "Hjjly}$Ehgn|hnl3)lg$\\Z%lg2x49'1" ascii
        $s11 = "3<9'9 )Nljbf&;9899898)O`{lofq&<9'9" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1516952 and 8 of them
}
