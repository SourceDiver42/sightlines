rule Sightlines_tlsh_2c38be2d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2c38be2d"
        date = "2026-12-04"
        campaign = "tlsh-2c38be2d"
        family = ""
        hash = "6c1035e5e9f81a1c597574427980d3341bed5c80561e7fbb7adc7d22b437d7b1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2c38be2d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "rem gHsrP/2CM+HGYq540nRrNzQmfmXXG7blO8iRmfkoJeApI9EFTun1jJgx5AhxZy+bwBWD4qKr6GdteVXt7Svq5cMfAIDRMXUT" ascii
        $s1 = "rem ACbxQUhQtcmpG51Q8KDjS+TOohrPOsNvYvJFmXxuqgVBVej/LwCnD9qzzd7J32yIDKpRRdTS764UFN8yTVRzhHL0vWA9kfo+" ascii
        $s2 = "rem HN+5uzj4LxrdNhqxaMJq9g90t3vqUl5osyB5Qwg/ZGjsAe7ti1V1MApbPszYBlUcndf7KlJTWuDP25SgAIXQ16YPFE0hhy6t" ascii
        $s3 = "rem XY+AWzAmRuG6IRu7MZFwJGO/SyYXswrfmCR0Jk3wrBKTHD6xEtaO1hjLVbV8Pp9GuXBHcNizgDfqTLMA4iU5lZ/xaEqV73Ul" ascii
        $s4 = "rem YjiVQM/UByVnqbdZ9SxcZtqmlLpTOLsuAGyUJhGTkI0iOh3TR0+HbofcMKJ81514RBD9mg0+0bW2CkTzc95jbvNsHFUpa8lP" ascii
        $s5 = "rem iKsvFTWV0wdEbYSKaLD/8T86MEKkpXEC4ZRBBW9fN//+O7NNWl9hqMJAq5gFU3chK6GEgwjjqUIgkRHC3L2J+QoM2Jfti1PG" ascii
        $s6 = "rem rEvAL/uYR6+yWZIRT2T2UTgwcnT6n8IiYJptklfqHJbezJiu9q/hDD8OcKj/0CsxSNbdAnkSFf5U+JVWeP5oKmQ33HevZGa0" ascii
        $s7 = "rem 65Z5n0Y1ll6Pex2feEA8IzLUFG+HB+5asTzTZH1CrRB2qpUoCrXyIXHJGM7huA3vxkmRofJdti+jNan1zgb9uilKxAV4XW/d" ascii
        $s8 = "rem fe5kat/BXI80g6P873sWR1fxIGj4i8PlFCVawQQzt69AAMtzudEq1n+pkDLOHNpnuUJvdH77NQRhRB2NTEbsoAovjxJgdfej" ascii
        $s9 = "rem 3H+MI5NxLdpFANjesiakmd1HcRCi/VvEe5BoPckJMktoGpTg87wtRYL2suejRnASmEyGJTu96Ufzbh6OrSqXQsEOs8DaMYuy" ascii
        $s10 = "rem DidUBHpcprG9fT/y6l1MBQFRF+vDG5oHl38MoPO4UCSPX9YjyltAI627iRSgmzxNaYVLnw5qNzWKu+/4GF2rQ1WeNlEAwRit" ascii
        $s11 = "rem X22stJAU8YNg5LjG7XcXEEnN+bnBM0/9dUfNQ/x91E+F7H2vlpoIKZRh6VaB8JZdCror+qzuGWBk2ikEyT49DvtQefTen/hY" ascii
    condition:
        filesize < 13495540 and 12 of them
}
