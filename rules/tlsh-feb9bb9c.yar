rule Sightlines_tlsh_feb9bb9c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-feb9bb9c"
        date = "2026-12-23"
        campaign = "tlsh-feb9bb9c"
        family = ""
        hash = "1181324bb2bc5e4105ffa9f9478de7a8892b455aae6551454ba95fac33242947"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-feb9bb9c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "})(typeof globalThis !== 'undefined' ? globalThis : window);" ascii
        $s1 = "        return cleanName(decodeURIComponent(m[1]).replace(/-/g, ' ').trim());" ascii
        $s2 = "  function itemNameFromTabUrl(urlString, type) {" ascii
        $s3 = "  var g = typeof globalThis !== 'undefined' ? globalThis : window;" ascii
        $s4 = "  function extractClothingNameFromPowerShell(text) {" ascii
        $s5 = "  function extractClothingNameFromUrl(urlString) {" ascii
        $s6 = "      const fromPs = extractClothingNameFromPowerShell(text);" ascii
        $s7 = "  function extractGameNameFromUrl(urlString) {" ascii
        $s8 = "  function extractGameNameFromPowerShell(text) {" ascii
        $s9 = "      const n = extractClothingNameFromUrl(urlString);" ascii
        $s10 = "    const n = extractGameNameFromUrl(urlString);" ascii
        $s11 = "    if (gameName.length > 50) gameName = gameName.substring(0, 50).trim();" ascii
    condition:
        filesize < 1048576 and 12 of them
}
