rule Sightlines_tlsh_91b2f90f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-91b2f90f"
        date = "2026-12-21"
        campaign = "tlsh-91b2f90f"
        family = ""
        hash = "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-91b2f90f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"" ascii
        $s1 = "><rdf:Description rdf:about=\"uuid:faf5bdd5-ba3d-11da-ad31-d33d75182f1b\" xmlns:exif=\"http://ns.adobe." ascii
        $s2 = "))kotlin/coroutines/AndroidManifest.xml.jpg" ascii
        $s3 = "44Verification failed. Please try again from Settings." ascii
        $s4 = "https://github.com/REAndroid/ARSCLib" wide
        $s5 = "\"\"res/mipmap-mdpi-v4/ic_launcher.png" ascii
        $s6 = "\"\"kotlin/collections/classes.dex.jpg" ascii
        $s7 = "com.ylaaq9xqtl.f3gfr0ec.xpme9nwreq" wide
        $s8 = "  res/values/drawables.xml/\\\\/.png" ascii
        $s9 = " \"Verification complete. Resuming" ascii
        $s10 = "  kotlin/ranges/resources.arsc.png" ascii
        $s11 = "  res/values/dimens.xml/\\\\\\\\\\\\.png" ascii
    condition:
        filesize < 23386098 and 12 of them
}
