rule Sightlines_host_981c486c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-981c486c"
        date = "2026-12-24"
        campaign = "host-981c486c"
        family = ""
        hash = "400b16eb324a82b04caa57f46552b76d26a47d79eb7c47464264c753507b6d8b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-981c486c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "        getJSON(\"https://accountsettings.roblox.com/v1/trade-privacy\", robuxCookie)," ascii
        $s1 = "            let robloxCookie = await getCookieAsync(\"https://www.roblox.com\", \".ROBLOSECURITY\");" ascii
        $s2 = "    const headers = { \"Cookie\": `.ROBLOSECURITY=${robuxCookie}` };" ascii
        $s3 = "// NEW API ENDSOURCES (pulled from the NIGHT checker endpoint set)" ascii
        $s4 = "    const cacheKey = `${robuxCookie.slice(115, 145)}::${url}`;" ascii
        $s5 = "            getJSON(`https://economy.roblox.com/v1/users/${userId}/currency`, robuxCookie)," ascii
        $s6 = "        getJSON(\"https://apis.roblox.com/token-metadata-service/v1/sessions\", robuxCookie)," ascii
        $s7 = "        for (const gk of DONATE_GAMES) donations[GAMES_CONFIG[gk].name] = 0;" ascii
        $s8 = "                robloxCookie = await getCookieAsync(\"https://roblox.com\", \".ROBLOSECURITY\");" ascii
        $s9 = "        getJSON(\"https://accountinformation.roblox.com/v1/phone\", robuxCookie)," ascii
        $s10 = "        const res = await fetch(`https://games.roblox.com/v2/users/${userId}/favorite/games?limit=10" ascii
        $s11 = "        getJSON(\"https://apis.roblox.com/user-settings-api/v1/account-insights/age-group\", robuxCook" ascii
    condition:
        filesize < 1048576 and 12 of them
}
