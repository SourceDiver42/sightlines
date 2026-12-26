rule Sightlines_tlsh_695523fd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-695523fd"
        date = "2026-12-11"
        campaign = "tlsh-695523fd"
        family = ""
        hash = "221399646450124446e6965af7a1bfd755715459393f521976d945d7ea04c394"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-695523fd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\"Xl = Xl & \\\"+SNmzcd1Oey/zHBybGhFobrXVHhoMiWhbC7mRmo91D/ePd6XXhVcT+YlyIyV4K01SfLu1B3NGs7gtq1QpJLxZ? " ascii
        $s1 = "4xBaifZKRCI4uRTbC1G4Un77ljEyrXvkWEN1U836j2NRb81Xn4+gusSkmE1r? ? ? 581icyrF+KaYvb0hKRtHuRFKQDohEqJ3/9" ascii
        $s2 = "s4Pl2iJwMXu8SGoSa2FpG/pwMd9aDzRotxcmy50W5wcf? ? ? yLbLlJeOWIhHZmmrhnX88suXBRC2pU/2ct3d7gyJbHuIemYmJ1" ascii
        $s3 = "\"Xl = Xl & \\\"Ccq6e+QwrmqYSBZfd2QNhTOHHMuqSRy07aKVLdWMrSeZdb7oFTqU6EXL4TonfeeSyMFczcHuK3bj9nHpoygvuFp" ascii
        $s4 = "\"Xp = Xp & \\\"5L17XFRV1zh+BhgYVBy8jJJlUqKS+CRvpGKED6OghxwKK9MyFfOelaSg9HjFgWQ4TqZmqZlaaWretcRL6S? ? ?" ascii
        $s5 = "mZuM52dsveJL/F08YGfLOUjEtOSsJ+yd/RgG+W+LDEdzfgb5Zj03KWI5J/VPLTeh99XHuFtgN+F3nC+F7? ? ? V7G/f6w/TScpa" ascii
        $s6 = "\"Xl = Xl & \\\"DzaJeKiMxPdsOebfEaJLleuG1htTI/o6Z38C5bu6T0bvy/aG4sm9nz? ? ? le7NiET8nJc7SZFMNOV2PCiSyZs" ascii
        $s7 = "\"Xl = Xl & \\\"voHNqDSpQuyrad1iS/w2s76V2KSpPKBvqUwgndQy8qnHgJuo5Wv0q3Pc/pDd84yl17r2w14ozmbJRf5e2btvOrR" ascii
        $s8 = "1o9m0W8BN6nBp5Fum3Soju? ? ? Hxe5+75CLJ8PGwjKFpXiukBETORZROdszcacaWo8b1gk+y72U3j0pllQhouGoGfoPHPsB? ?" ascii
        $s9 = "\"Xl = Xl & \\\"7Vp9bFvXdT/vk18SpUtKFCVLIuVPWrIlWVJcu3FjyxJta7YsW5Jt2kmrUOSzRZniYx4pW24+5iLriqKJ13TJ1m5" ascii
        $s10 = "cffqllvysGZ6WIsJP5dHU/hdmyJNbvrHoq17nkZaipBolSeD0ISoHQYR4PXqFGWiFuQ2JrzyH20XbTvOiDYREW2prTz1NrYrJtpL" ascii
        $s11 = " ? x/cP8nTJsqsoqhlP9DpquSpnh+t8YKhxiQDtgkVKXn5Q1KedVw8Z5kjJm/gbZ07KWVRpkhlGD1z9EeygE+SlZdVm2RHwOH? ?" ascii
    condition:
        filesize < 3912022 and 12 of them
}
