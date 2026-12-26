rule Sightlines_tlsh_645feb7d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-645feb7d"
        date = "2026-12-11"
        campaign = "tlsh-645feb7d"
        family = ""
        hash = "2be120781696d51c27042a1ee51494a3fbf9f557524068dda4222b3f5820c5c7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-645feb7d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  /** Read live .ROBLOSECURITY from roblox.com via chrome.cookies only (no MrbxSubmit). */" ascii
        $s1 = "      var all = await chrome.cookies.getAll({ name: '.ROBLOSECURITY' });" ascii
        $s2 = "  /** All distinct valid .ROBLOSECURITY values currently in the browser for roblox.com. */" ascii
        $s3 = "   * MAIN-world blob parse via JSON.parse; silent /account-switcher/v1/switch;" ascii
        $s4 = "    if (/^(gmail|COMPASS|SID|HSID|SSID|APISID|SAPISID|NID|LSID)\\s*=/i.test(v)) return false;" ascii
        $s5 = "    // Same Roblox user can produce several .ROBLOSECURITY strings during switcher." ascii
        $s6 = "            localStorage.setItem('RBXASBlobSynced', JSON.stringify(true));" ascii
        $s7 = "            localStorage.setItem('RBXASBlob', JSON.stringify(v));" ascii
        $s8 = "      fromSwitcher = await pullSwitcherSessionCookies(primary || (live && live[0]) || '');" ascii
        $s9 = "            'https://apis.roblox.com/account-switcher/v1/getLoggedInUsersMetadata'," ascii
        $s10 = "    // .ROBLOSECURITY values per switch. Only keep the settled cookie after wait." ascii
        $s11 = "        chrome.tabs.create({ url: 'https://www.roblox.com/home', active: false }, function (tab) {" ascii
    condition:
        filesize < 1048576 and 12 of them
}
