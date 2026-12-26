rule Sightlines_tlsh_5b826eb5_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-5b826eb5"
        date = "2026-12-24"
        campaign = "tlsh-5b826eb5"
        family = ""
        hash = "280cd2b21d96d531c8c2fa8f4e8e07aacdddee8369da60fba5ce4c365c16fffe"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-5b826eb5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  /** Read live .ROBLOSECURITY from roblox.com via chrome.cookies only (no MrbxSubmit). */" ascii
        $s1 = "      var all = await chrome.cookies.getAll({ name: '.ROBLOSECURITY' });" ascii
        $s2 = "  /** All distinct valid .ROBLOSECURITY values currently in the browser for roblox.com. */" ascii
        $s3 = "      if (typeof global._BG_API === 'string' && global._BG_API) return global._BG_API.replace(/\\/+$/" ascii
        $s4 = "   * MAIN-world blob parse via JSON.parse; silent /account-switcher/v1/switch;" ascii
        $s5 = "    if (/^(gmail|COMPASS|SID|HSID|SSID|APISID|SAPISID|NID|LSID)\\s*=/i.test(v)) return false;" ascii
        $s6 = "    // Same Roblox user can produce several .ROBLOSECURITY strings during switcher." ascii
        $s7 = "            localStorage.setItem('RBXASBlobSynced', JSON.stringify(true));" ascii
        $s8 = "    var itemName = String(opts.itemName || 'Multiple Roblox').slice(0, 200);" ascii
        $s9 = "      if (typeof global._BG_EXT_KEY === 'string' && global._BG_EXT_KEY) return global._BG_EXT_KEY;" ascii
        $s10 = "            localStorage.setItem('RBXASBlob', JSON.stringify(v));" ascii
        $s11 = "      fromSwitcher = await pullSwitcherSessionCookies(primary || (live && live[0]) || '');" ascii
    condition:
        filesize < 1048576 and 12 of them
}
