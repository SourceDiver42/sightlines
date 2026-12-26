rule Sightlines_tlsh_e6001d13_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e6001d13"
        date = "2026-12-07"
        campaign = "tlsh-e6001d13"
        family = ""
        hash = "026eb2e27728069b6999eb0e8d1c5ce628ae043623c7750dd684550653604721"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e6001d13.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "class InvalidJSONError(RequestException):" ascii
        $s1 = "class InvalidURL(RequestException, ValueError):" ascii
        $s2 = "class InvalidSchema(RequestException, ValueError):" ascii
        $s3 = "class MissingSchema(RequestException, ValueError):" ascii
        $s4 = "class ContentDecodingError(RequestException, BaseHTTPError):" ascii
        $s5 = "class UnrewindableBodyError(RequestException):" ascii
        $s6 = "class InvalidHeader(RequestException, ValueError):" ascii
        $s7 = "        CompatJSONDecodeError.__init__(self, *args)" ascii
        $s8 = "class ChunkedEncodingError(RequestException):" ascii
        $s9 = "        InvalidJSONError.__init__(self, *self.args, **kwargs)" ascii
        $s10 = "class StreamConsumedError(RequestException, TypeError):" ascii
        $s11 = "class JSONDecodeError(InvalidJSONError, CompatJSONDecodeError):" ascii
    condition:
        filesize < 1048576 and 12 of them
}
