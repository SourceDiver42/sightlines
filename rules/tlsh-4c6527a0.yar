rule Sightlines_tlsh_4c6527a0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-4c6527a0"
        date = "2026-12-08"
        campaign = "tlsh-4c6527a0"
        family = ""
        hash = "18cf920b4f511e0f6f93e1d86961f4de014c3b87a50c23910bac63cf410cac83"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-4c6527a0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  console.log('[mrm-accounts] script loaded, build=' + 'v3-2026-05-11T18-validate-trim');" ascii
        $s1 = "    var url = 'https://games.roblox.com/v1/games?universeIds=' + uniq.join(',');" ascii
        $s2 = "      '<svg viewBox=\"0 0 12 12\" fill=\"currentColor\" aria-hidden=\"true\"><path d=\"M2 1.5l8 4.5-8 4.5V1" ascii
        $s3 = "\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M2.5 6.5l2.5 2.5L9.5 3.5\"></path></svg>'" ascii
        $s4 = "  var ROBLOX_HOME = 'https://www.roblox.com/home';" ascii
        $s5 = "\"round\" stroke-linejoin=\"round\"><path d=\"M2.5 3.5h7\"></path><path d=\"M4 3.5V2.5a1 1 0 0 1 1-1h2a1 1 " ascii
        $s6 = "    return cookiesGet('.ROBLOSECURITY').then(function (c) {" ascii
        $s7 = "ke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"8\" r=\"3.5\"></circl" ascii
        $s8 = "            expirationDate: Math.floor(Date.now() / 1000) + COOKIE_EXPIRY_SEC" ascii
        $s9 = "        chrome.storage.local.get(STORAGE_KEY, function (data) {" ascii
        $s10 = "    chrome.tabs.create({ url: ROBLOX_HOME });" ascii
        $s11 = "      '<svg viewBox=\"0 0 12 12\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.4\" stroke-linecap=" ascii
    condition:
        filesize < 1048576 and 11 of them
}
