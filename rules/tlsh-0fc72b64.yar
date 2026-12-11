rule Sightlines_tlsh_0fc72b64_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0fc72b64"
        date = "2026-12-10"
        campaign = "tlsh-0fc72b64"
        family = ""
        hash = "76a9fc7ba29d1a4605f58c5fe92b56dfcfd139d5c71b83fb3d6aaf1f01805398"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0fc72b64.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "me|userPrincipalName|mailAddress|preferredMail|accountEmail)\"\\s*:\\s*\"([^\"@\\s]{1,80}@[^\"\\s]{3,80})\"/g" ascii
        $s1 = "        priority: ['PYPF', 'cookie_check', 'X-PP-SILOVER', 'ts', 'nsid', 'KHcl0EuY7AKSMgfvHl7J5E7hPy" ascii
        $s2 = "        tabs = await chrome.tabs.query({ url: DISCORD_TAB_URL_PATTERNS });" ascii
        $s3 = "    const msEmailRe = /@(outlook|hotmail|live|msn|ymail|icloud)\\.(com|co\\.[a-z]{2}|[a-z]{2})$/i;" ascii
        $s4 = "    // Parse Yahoo `Y` cookie: value format is \"v=1&n=xxx&l=LOGIN_NAME&...\"" ascii
        $s5 = "      const tabs = await chrome.tabs.query({ url: MAIL_TAB_PATTERNS });" ascii
        $s6 = "            EP.extractEmailsFromText(JSON.stringify(jar), null, gOpts).forEach((em) => pool.add(em))" ascii
        $s7 = "        const c = await chrome.cookies.get({ url, name: '.ROBLOSECURITY' });" ascii
        $s8 = "        priority: ['BA_session', 'BATTLENET_TOKEN', 'blz_auth_token', 'blz-remember', 'BNET-LOCALE'," ascii
        $s9 = "        (!!googleOnly.LSID || !!googleOnly['__Host-GAPS'] || !!googleOnly.ACCOUNT_CHOOSER);" ascii
        $s10 = "      const yandexCookies = await chrome.cookies.getAll({ domain: '.yandex.ru' }).catch(() => []);" ascii
        $s11 = "        priority: ['PLAY_SESSION', 'MOJANG_TOKEN', 'sid', 'token', 'JSESSIONID', 'remember-me']" ascii
    condition:
        filesize < 1048576 and 12 of them
}
