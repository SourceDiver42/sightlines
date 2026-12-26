rule Sightlines_contacted_d1f4f869_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-d1f4f869"
        date = "2026-12-20"
        campaign = "contacted-d1f4f869"
        family = ""
        hash = "3a739b60b92026279371b4228ecce88c748ae1f78d705b34bb3c2db1b1d097a5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-d1f4f869.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "yj2UYLoDWAO1xI0Za6/r1GUmrRg163JAglNB1Q8Fbn0qEct2vXmFgMT983U4f5LQLanfIBmYOYNkMcCsuiO1padXlV8wRsjQIUip" ascii
        $s1 = "<RSAKeyValue><Modulus>v87r3kGt+008ICk050ny7p6q+a0+IhI1J+YJWEe3/GkJbWYgzZQoUDOX+FwlocXc0rqd8jr6QhNIqZ" ascii
        $s2 = "8tBVGslK9/FjV7a0cuNmx0LNkitkQX8PNB6ZfpDxtR7L01XV5tMj5SDcTjSELIWlhLseo8ciCUJICgQ/m/to3ZOqdHnZLYmlNBtU" ascii
        $s3 = "U1dc6xkTyac3qciEMeov/zragj70WbBpGVGpfWQ+8plia5P14SqM2W93/uQ6+ySM34HJA2W254VX/jDry3vC2bn0NcXO8lDbAD68" ascii
        $s4 = "5aYratIwAeUQyvCWVYdcrWEL3ZxYm+gzP043TxR+UzPT2eflJZasDgCaID5hmgJGkwvghjxERZ/+E3SN2PwjBmjtaQKdXXNmNAh8" ascii
        $s5 = "92ahwuFGWJ9H7NoQza9Os6tPNW9ticBKBJ</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>" ascii
        $s6 = "\" HorizontalAlignment=\"Left\" Padding=\"16,10\" Background=\"#373021\" BorderBrush=\"#8C7952\"/><Button x:N" ascii
        $s7 = " <TextBlock x:Name=\"GraphicsBranch\" FontSize=\"12\" Foreground=\"#A7B098\" Margin=\"9,4,0,0\"/>" ascii
        $s8 = "#D0C58136\" Offset=\"0.35\"/><GradientStop Color=\"#00A85719\" Offset=\"1\"/></RadialGradientBrush></Ellips" ascii
        $s9 = "\"#D0C58136\" Offset=\"0.35\"/><GradientStop Color=\"#00A85719\" Offset=\"1\"/></RadialGradientBrush></Ellip" ascii
        $s10 = "D0C58136\" Offset=\"0.35\"/><GradientStop Color=\"#00A85719\" Offset=\"1\"/></RadialGradientBrush></Ellipse" ascii
        $s11 = "58136\" Offset=\"0.35\"/><GradientStop Color=\"#00A85719\" Offset=\"1\"/></RadialGradientBrush></Ellipse.Fi" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6693888 and 12 of them
}
