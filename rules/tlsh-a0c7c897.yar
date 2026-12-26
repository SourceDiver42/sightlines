rule Sightlines_tlsh_a0c7c897_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a0c7c897"
        date = "2026-12-20"
        campaign = "tlsh-a0c7c897"
        family = ""
        hash = "0803dd53044fb19c33b1e88b7c2b95221c05a5ebc0d5ae9861f0a9a453c781d7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a0c7c897.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "((res/values/integers.xml/im9=_zi@ydbq.png" ascii
        $s1 = "''res/values/strings.xml/@rjo8+27h4&7.xml" ascii
        $s2 = "''res/values/styles.xml\"/33op=dhom%46.png" ascii
        $s3 = "&&res/values/dimens.xml/=nd51ef807%o.png" ascii
        $s4 = "&&res/values/public.xml/5d~jqf3u%gen.xml" ascii
        $s5 = "''res/values/styles.xml\"/gnzco6bs71%y.png" ascii
        $s6 = "&&res/values/dimens.xml/w%h&5if=i6ka.png" ascii
        $s7 = "))res/values/drawables.xml/3=~n&hgwtquf.xml" ascii
        $s8 = "%%/AndroidManifest.xml/fju7gztg-usq.png" ascii
        $s9 = "&&res/values/public.xml/m91tr8-2pkpe.png" ascii
        $s10 = "''res/values/strings.xml/y=f7n%@99i3n.png" ascii
        $s11 = "&&res/values/arrays.xml/hgqktc7q+h%v.png" ascii
    condition:
        filesize < 6346352 and 12 of them
}
