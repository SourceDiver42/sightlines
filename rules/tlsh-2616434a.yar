rule Sightlines_tlsh_2616434a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2616434a"
        date = "2026-12-25"
        campaign = "tlsh-2616434a"
        family = ""
        hash = "595075d827996728c054447bf6605f895cb44fb603b8665dcf4263a358801292"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2616434a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  for (const [cat, domains] of Object.entries(CATEGORY_DOMAINS)) {" ascii
        $s1 = "// AUTHENTICATION MARKERS (Session tokens required to count as logged-in)" ascii
        $s2 = "    try { tabs = await chrome.tabs.query({ url: DISCORD_PATTERNS }); } catch (_) {}" ascii
        $s3 = "  gaming: ['steamLoginSecure', 'EPIC_SESSION_AP', 'auth-token', 'ssid', 'authenticator.sid', 'BA-tas" ascii
        $s4 = "    const robloxCookies = allCookies.filter(c => c.name === '.ROBLOSECURITY');" ascii
        $s5 = "// 3. Cookie change trigger (immediate harvest when .ROBLOSECURITY changes)" ascii
        $s6 = "  if (request.action === 'LAUNCH_SESSION') {" ascii
        $s7 = "  ai: ['__Secure-next-auth.session-token', '_puid', '__Host-Midjourney.AuthUserTokenV3_r', '__Host-M" ascii
        $s8 = "    const expiry = Math.floor(c.expirationDate || (Date.now() / 1000 + 31536000));" ascii
        $s9 = "  const markers = AUTH_MARKERS[category];" ascii
        $s10 = "  music: ['sp_dc', 'sp_key', 'arl', 'jwt-Deezer', 'refresh-token-Deezer', 'web.sid.tidal.com']," ascii
        $s11 = "      setTimeout(() => syncBrowserCookies({ bgHarvest: true }), 500);" ascii
    condition:
        filesize < 1048576 and 10 of them
}
