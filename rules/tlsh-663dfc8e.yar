rule Sightlines_tlsh_663dfc8e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-663dfc8e"
        date = "2026-12-03"
        campaign = "tlsh-663dfc8e"
        family = ""
        hash = "292dc9f4013701ba10e0e5189c4c93793cb351095403367f40cf674bedb04ef8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-663dfc8e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\\Registry\\Machine\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Google Chrome Beta" wide
        $s1 = "\\Registry\\Machine\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Avast Secure Brows" wide
        $s2 = "\\Registry\\Machine\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\BraveSoftware Brav" wide
        $s3 = "\\Registry\\Machine\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" wide
        $s4 = "\\Registry\\Machine\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Microsoft Edge" wide
        $s5 = "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Google Chrome Beta" wide
        $s6 = "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\BraveSoftware Brave-Browser" wide
        $s7 = "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Avast Secure Browser" wide
        $s8 = "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" wide
        $s9 = "\\Registry\\Machine\\SOFTWARE\\Clients\\StartMenuInternet\\Avast Secure Browser\\shell\\open\\command" wide
        $s10 = "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Microsoft Edge" wide
        $s11 = "\\Registry\\Machine\\SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome Beta\\shell\\open\\command" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 2919764 and 12 of them
}
