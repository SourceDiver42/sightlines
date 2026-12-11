rule Sightlines_tlsh_c7db579f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c7db579f"
        date = "2026-12-10"
        campaign = "tlsh-c7db579f"
        family = ""
        hash = "4524afa3d6149160042fd8b9ec12461f490486b5a33c226c8696ba7882616c5c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c7db579f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "f6mdTvdtTvX0hPkBBT1MNQlu9kespsR3KWv9R7+7AjBTHFxoOAJbZGgBvC5jMEqytIcDOwrVE3XB88jejltHNp7ahUFXEHbgqtPp" wide
        $s1 = "28mG6aktWoyHe/MzkrOKQ529fQifm7c3/xJ0txLbjWOmMGBKU+IVCHgLbnhUi5C6wMYKpOHS3Zp5UlrofJ3pNpz4EQm6sR5aC7Dw" wide
        $s2 = "qUIwgG8uai7FqaokQZovS1w6JWwMyWE1Ec5KAyEgHL5xxhWN/agiX80O1KhH+6U3FWCejV4AbO5ls+8Xpmk87SmmnRLRx0Jk16t3" wide
        $s3 = "DsZTImCb8zbao/69R1K8FQmm9EY1y5opp6Cyl+mWHJofXv36yqYIuEvOkj/jibYGV+Ae5dkMYhPeobVwJswFP7Ds+tlrbLGt9lc9" wide
        $s4 = "<RSAKeyValue><Modulus>xCIOwiaeybDa2jWSGB+ZAJ52h8ZuByNv6w8Littg5PH4J6FcEi+glANa9vsxfdu6e8TsFpcgVKvmkm" wide
        $s5 = "YQT6FpbotUo8EhTPB+n0D5GkASfgqldRV9OKEUzl9Hnn82fRcTH4KQ103DsniompaF5uhCNlENHMnft61FgNO2KxpvNfgyiYCcw8" wide
        $s6 = "vjgjmjMHi3ncLbftgEPbU4xzOxOznVY5rVq6+ZA8ORWdfDTlhdf6YEiJdvRSRa6vKnxtttck19BCGiI+n1IPHz/tkdF0Tdm1CC4y" wide
        $s7 = "8VwuHvMLK7z3ji4byJkQ6lYHijkHZgNKrmJsk9EK17Q0uT6Jl7fM9PJQDw0zwCOP0ypndqtT3LolUCM4vrHeLhpWRsQ68vunDYo/" wide
        $s8 = "qIzw5owKsW6UMNSAyl8qpAF9yKieF3o8Nhe4j4Cnl9aQWk3VM2Z5Y30Qyij1yLZLoU/+dhajGwQNNlv1sXW2GSo8QSgRCbXGuHhm" wide
        $s9 = "PDs6dk3WotU0vNX3RTxH2UFOK/HQ6LrEyLI82JGheeBx3U9Dkz/90Qx6QG4hpbDty9EYnoYs+kLheY+/aBqiIxq8UmcfcHLiFPMB" wide
        $s10 = "+l7yOvvcfTFW7rL3vK4jd7ITiZEa7iCXFYWftmwHz9wkBd/a2NawH+Oz4pu4jPCO9wVL0fXA5+WK1D22s2p0E3EK/6SXeMaREORV" wide
        $s11 = "oOrE9UUjBESCowkIOcdUNGAB2HOXFsbejSsP4oDLHQe/p3J7b6NIh622ZQLY/awWt28nHsMA+N7Jpenmj0aA2dYEqIudNb4IIrLT" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
