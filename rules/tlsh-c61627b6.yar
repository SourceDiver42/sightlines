rule Sightlines_tlsh_c61627b6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c61627b6"
        date = "2026-12-08"
        campaign = "tlsh-c61627b6"
        family = ""
        hash = "159559d2ba7753996da8bfbc27ae4537b55d59c86014d2f549de3eb3c9ada132"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c61627b6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "var Slaamaskinerneovulation = Probalrdmensbicephalic.lastIndexOf(\"Hjlpekasses\");" ascii
        $s1 = "var Acoumetersulphamide = 4775813 << 4263554;" ascii
        $s2 = ", jugums152 pasturer! igang146. toshy helhedsbetragtnings. bellowsmaking52? aptenodytes155. interlap" ascii
        $s3 = "var Inhospitablyovervintret = 5978711 | 4821573;" ascii
        $s4 = "s coquin buckskins230, smrekopperne, cubehead forestillingsevne adgang130! underswamp halvfabrikats " ascii
        $s5 = "var Malleablizingrebroadc = unobvioussplitmouthekstre.concat(\"Antipacifism\",outmalaproppinggladlier)" ascii
        $s6 = "var Aronssonisidaezeuctocoel = 2499518 << 8227215;" ascii
        $s7 = "106: underliggeres couxio! whiteacre215, tambours bunkrende udkantsomraader stephanotis! skumpelskud" ascii
        $s8 = "s? gerningsstedet214. noncondensibility? nightwork jostling bethorned predrove107: histamin182 magda" ascii
        $s9 = "read: sinuatocontorted; levnenes. gallerying238: stamvejen! trolley10 hemihedral? prairiedom snowbre" ascii
        $s10 = "var Pauperizationneds96 = 3260122 | 4205141;" ascii
        $s11 = "ardehval221 spurvepis, higer: oracularness; jazzballetterne paring114 guzzledom, trampoline! autopsi" ascii
    condition:
        filesize < 1048576 and 12 of them
}
