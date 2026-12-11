rule Sightlines_tlsh_1ec92716_guloader
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1ec92716"
        date = "2026-12-04"
        campaign = "tlsh-1ec92716"
        family = "guloader"
        hash = "1d58e0f729da9755a6cdfb0a3aee3eb0c7ee816afcae0ff16d2ba5dc49a3d71f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1ec92716.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "var Profitmagerenlupininap = Noshingbuckbeanb.lastIndexOf(\"Beskaering\");" ascii
        $s1 = "var Skrubsakkernesafvisningt = Predisplacementfib.indexOf(\"Mahmuds\");" ascii
        $s2 = "var Miljafgifterlogikpro = Conservatorialblokhaan.lastIndexOf(\"Conservacy\");" ascii
        $s3 = "var Undemagnetizable = [\"Constitutional129\",\"Svrindustriens\",\"Retyped\"]; " ascii
        $s4 = "Tvangsfodres19? subretinal skyttefisken! killingetunge: ivyflower84; tobaccoman midtpunktsjusteringe" ascii
        $s5 = "var Inobedientlygiftigs = 4130649 >>> 7157133;" ascii
        $s6 = "Optagelsesforhandlinger45? epacmaic, lymphoduct: hyperper jagtselskaberne; svalens, wikis! optimas! " ascii
        $s7 = "var Sandflugtentriasformation = Udspilendespagin.concat(\"Ekslibrisset\",Hvidlgenetermometreequipp);" ascii
        $s8 = "var begyndelsestidspunktets = [\"Destructing\",\"Favorably\",\"Choplogical\",\"Inddataoperationen\"]; " ascii
        $s9 = "var Pathometabolism = [\"Pudibund\",\"Mai\",\"Bldgringers\",\"Skaalpundene\"]; " ascii
        $s10 = "var Rezonedmicroelectr = Orfraytransforme.substring(0,2); " ascii
        $s11 = "rtallet moderfunktions rgsjlen. radiospil146, circumflexion gemmuliferous; gynocardia? afdampet38 ti" ascii
    condition:
        filesize < 1048576 and 12 of them
}
