rule Sightlines_tlsh_608f356f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-608f356f"
        date = "2026-12-10"
        campaign = "tlsh-608f356f"
        family = ""
        hash = "2bfb753de2f6ccc68bb90dc3d97af446bd570dfd3ff3bd309f2e04e1ce60c130"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-608f356f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  var YT_PROMO_VIDEO = 'https://www.youtube.com/watch?v=asJAmXSWebI&t=3s';" ascii
        $s1 = "  var YT_PROMO_CHANNEL = 'https://www.youtube.com/@keyztonbeats';" ascii
        $s2 = "      chrome.storage.local.remove([YT_FLOW_RESUME_KEY], function () {" ascii
        $s3 = "      g.RBX_LABS_USE_LOCAL_API === true && isLocalHttpOrigin(cfgMain) ? cfgMain : pub;" ascii
        $s4 = "      chrome.storage.local.get([YT_FLOW_RESUME_KEY], function (r) {" ascii
        $s5 = "        chrome.storage.local.remove([RBX_N401_BLOCK_KEY], function () {" ascii
        $s6 = "    var bootMsgs = getToolParam() === 'bot-follower' ? FOLLOWER_LOADING : LOADING_MSG;" ascii
        $s7 = "        chrome.storage.local.get([RBX_N401_BLOCK_KEY], function (r) {" ascii
        $s8 = "  var RBX_N401_BLOCK_KEY = 'rbxLabsNotFresh401Block';" ascii
        $s9 = "      var msgs = getToolParam() === 'bot-follower' ? FOLLOWER_LOADING : LOADING_MSG;" ascii
        $s10 = "        profile = Object.assign({}, DEFAULT_PROFILE, p);" ascii
        $s11 = "  gx().__mrmRunAccountsAddWithStartFlow = function (pendingEntry) {" ascii
    condition:
        filesize < 1048576 and 12 of them
}
