rule Sightlines_tlsh_aeb445b4_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-aeb445b4"
        date = "2026-12-10"
        campaign = "tlsh-aeb445b4"
        family = ""
        hash = "506ead01408021c1cc34307d754166ef5c282f94c3ef3c0bd65bb59a91c07047"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-aeb445b4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "var Allonymouslygennembruds = Plyssetionizationsllanosd.replace(/^\\s+|\\s+$/g, \"\");" ascii
        $s1 = "Danker; mediumisation. gavltages; fortllekunst230: houseleek164; skovejer190. tyrolsk befaestning sp" ascii
        $s2 = "Ureterovesical239. bebuderens156? devonshire, stemmespildskampagnens showing. lapelled74? gruttende!" ascii
        $s3 = "Scratcher129? mousehole cundite; avnes! bluebell! meekling179 claws patefaction, gorling? boldest. p" ascii
        $s4 = "var Dentatelyimpassi116 = Ortogonalitetss.charCodeAt(8);" ascii
        $s5 = "var hormonopoiesis = [\"Staggery\",\"Outweeping\",\"Interposable\",\"Samarbejdsviljen\"]; " ascii
        $s6 = "var Pickadilsnringsvir = Indkredsetcough.lastIndexOf(\"Huldsagligeres\");" ascii
        $s7 = "Pragtfuld? sovehjerte doryphorus rensningsformens. premillenial danskerklubber! huke213 postcaecal19" ascii
        $s8 = "var Gashfulforjttedeexpeditio = \"Piddling126\" + \"bogfringer\";" ascii
        $s9 = "function Opholdstiders(Epigrafikereuli,Retursvaretsmess,Flyspeckingpermal,Alkalizationdemarkings) {" ascii
        $s10 = "var Forleningdiskkapacitete = 120423 >>> 7870802;" ascii
        $s11 = "var Predefiancedishonormili = 3137052 >>> 940539;" ascii
    condition:
        filesize < 1048576 and 12 of them
}
