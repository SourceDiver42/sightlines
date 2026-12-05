rule Sightlines_tlsh_588597b9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-588597b9"
        date = "2026-12-02"
        campaign = "tlsh-588597b9"
        family = ""
        hash = "4750e4be0b50d49992a299ebced7a468ebde13e5b238812c9c926bbe2ba25f2e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-588597b9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  '+SNmzcd1Oey/zHBybGhFobrXVHhoMiWhbC7mRmo91D/ePd6XXhVcT+YlyIyV4K01SfLu1B3NGs7gtq1QpJLxZ? ? ? a67+tG" ascii
        $s1 = "I4uRTbC1G4Un77ljEyrXvkWEN1U836j2NRb81Xn4+gusSkmE1r? ? ? 581icyrF+KaYvb0hKRtHuRFKQDohEqJ3/9s4Pl2iJwMX" ascii
        $s2 = "JL/F08YGfLOUjEtOSsJ+yd/RgG+W+LDEdzfgb5Zj03KWI5J/VPLTeh99XHuFtgN+F3nC+F7? ? ? V7G/f6w/TScpaPyQzlKvcQO" ascii
        $s3 = "TQg1VrrYr21xKubM2f21TcP+hUnBx5tsFG6ejGW+X? ? ? PjDoWEU759l6v6dr62vkDt5u5v373faIHGLQlweIlqJEyhvx8Q7PR" ascii
        $s4 = "103lrbT8nX4G3qQEO37bINndoy3Im8S/LC9FUZLtIyWjFov0DQmwX/bHl1? ? ? 5W2o8K3S/6ky9h9Mj3xPbEcFLD22xqpxucDe" ascii
        $s5 = "IDivazYMZiuwZqZrWIaMndlZpoFzHXwJi7PT37RCu2Z6toXRaB0v4zXHFacNhEO0QHCsp2xc2DciaR8myJ1+kuj9Mp4nvlKdy592" ascii
        $s6 = "  'DzaJeKiMxPdsOebfEaJLleuG1htTI/o6Z38C5bu6T0bvy/aG4sm9nz? ? ? le7NiET8nJc7SZFMNOV2PCiSyZs4xBaifZKRC" ascii
        $s7 = "  '7Vp9bFvXdT/vk18SpUtKFCVLIuVPWrIlWVJcu3FjyxJta7YsW5Jt2kmrUOSzRZniYx4pW24+5iLriqKJ13TJ1m5Fug3N0KBY1" ascii
        $s8 = "ZFbdd52dct2126vly5Y1YVjVukCVM3bnhIInMCW4y65XVy2dN4pVLCB0w8gxhVXFRx3oWs9EJjHDlTInTC9lrPKct+zwmkkYfaCR" ascii
        $s9 = "nBp5Fum3Soju? ? ? Hxe5+75CLJ8PGwjKFpXiukBETORZROdszcacaWo8b1gk+y72U3j0pllQhouGoGfoPHPsB? ? ? 6LIrBav" ascii
        $s10 = "ldsVwezVvOSqHUMOcxO5s/Vlh0ss6VcVbG/PF83uG+dGl1pTabXI8KrHLjNjgv55KvQQdXC8W85fBoV+xgtmIdz65YZ+h49VRpJV" ascii
        $s11 = "3ChFhGPB6Er? ? ? KsiU2pPd7ynG94rYsWveP9X38tf4cyrsTNOtnzcLtWLPl5q7MsV/k4js3/9rb9U+03CHZ7763ILE7aDQ3U6" ascii
    condition:
        filesize < 2345226 and 12 of them
}
