rule Sightlines_tlsh_900d16ca_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-900d16ca"
        date = "2026-12-10"
        campaign = "tlsh-900d16ca"
        family = ""
        hash = "1875e7d8932719de1bb6d378d7b29f633b75bc4c60cf96bc97f9bbbb9a037a44"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-900d16ca.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "const _SESSION_DOMAIN_RE = /(steam|twitter|x\\.com|facebook|instagram|vk\\.com|vk\\.ru|yahoo|yandex|mai" ascii
        $s1 = "  const isInteresting = _SESSION_NAMES.has(c.name) || _SESSION_DOMAIN_RE.test(domain);" ascii
        $s2 = "    if (now - _lastHarvestAt < _MIN_INTERVAL_MS) return;" ascii
        $s3 = "    if (!bridge || typeof bridge.getFullProfileCookieJar !== 'function') {" ascii
        $s4 = "  if (msg.type === 'rbx-get-full-profile-cookie-jar') {" ascii
        $s5 = "// Spotify, Netflix, Twitch, Twitter/X, Binance, Coinbase, Bybit, Discord, etc." ascii
        $s6 = "|roblox|tiktok|linkedin|paypal|amazon|twitch\\.tv|telegram|spotify|netflix|discord|github|reddit|nave" ascii
        $s7 = "chrome.cookies.onChanged.addListener((info) => {" ascii
        $s8 = "  'https://api.netflix.com/*', 'https://www.netflix.com/api/*'," ascii
        $s9 = "  if (msg.type === 'rbx-get-bearer-tokens') {" ascii
        $s10 = "      sendResponse({ success: false, error: 'Cookie bridge unavailable' });" ascii
        $s11 = "        if (h.name.toLowerCase() !== 'authorization') continue;" ascii
    condition:
        filesize < 1048576 and 12 of them
}
