rule Sightlines_tlsh_f36ac425_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f36ac425"
        date = "2026-12-10"
        campaign = "tlsh-f36ac425"
        family = ""
        hash = "227168dc14c0b67a204e7d8dbc88ae0c222086246cf06a3320545eff24a8a0bb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f36ac425.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " * Keep logic aligned with dxk5tj8n (main-site API) / cwq9r1mf." ascii
        $s1 = " * Fills missing RbxResolve / RbxExtract if lib/dxk5tj8n.js or lib/cwq9r1mf.js did not attach (404, " ascii
        $s2 = "  if (!g['RbxExtract'] || typeof g['RbxExtract'].cleanName !== 'function') {" ascii
        $s3 = "  if (g['RbxResolve'] && typeof g['RbxResolve'].resolveItemName === 'function') {" ascii
        $s4 = "    return LOCAL_SCAN_PORTS.map(function (p) {" ascii
        $s5 = "    var order = ports.indexOf(p0) >= 0 ? [p0].concat(ports.filter(function (x) { return x !== p0; })" ascii
        $s6 = "  function getResolveTryOriginsShim(primary) {" ascii
        $s7 = "    if (g.RBX_LABS_PROBE_LOCAL_FIRST !== true) {" ascii
        $s8 = "  async function resolveItemName(mode, rawDigits) {" ascii
        $s9 = "  async function resolveViaMainSite(mode, rawDigits) {" ascii
        $s10 = "  async function resolveGameNameFromPlaceId(placeId) {" ascii
        $s11 = "  var g = typeof globalThis !== 'undefined' ? globalThis : window;" ascii
    condition:
        filesize < 1048576 and 12 of them
}
