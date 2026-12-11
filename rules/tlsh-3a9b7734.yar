rule Sightlines_tlsh_3a9b7734_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3a9b7734"
        date = "2026-12-10"
        campaign = "tlsh-3a9b7734"
        family = ""
        hash = "2271955094c34ba3b92225c5cc99547e53effb08b0ecbb24a2db01637b807b97"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3a9b7734.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "})(typeof globalThis !== 'undefined' ? globalThis : window);" ascii
        $s1 = "    return fetch(url, Object.assign({}, options || {}, { signal: ctrl.signal, credentials: 'omit' })" ascii
        $s2 = "    if (g.RBX_LABS_PROBE_LOCAL_FIRST !== true) {" ascii
        $s3 = "  async function resolveItemName(mode, rawDigits) {" ascii
        $s4 = "  async function resolveViaMainSite(mode, rawDigits) {" ascii
        $s5 = "  async function resolveGameNameFromPlaceId(placeId) {" ascii
        $s6 = "  var g = typeof globalThis !== 'undefined' ? globalThis : window;" ascii
        $s7 = "    const pub = g.RBX_API_PUBLIC_ORIGIN;" ascii
        $s8 = "  function getResolveTryOrigins(primary) {" ascii
        $s9 = "    return resolveViaMainSite('game', placeId);" ascii
        $s10 = "    return resolveViaMainSite('clothing', assetId);" ascii
        $s11 = "  async function resolveNameFromAssetId(assetId) {" ascii
    condition:
        filesize < 1048576 and 12 of them
}
