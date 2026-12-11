rule Sightlines_tlsh_fceebbff_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fceebbff"
        date = "2026-12-07"
        campaign = "tlsh-fceebbff"
        family = ""
        hash = "1fac8ba8659d64d919d0b9bf7e72c4caaba59ce716eaab570a1daacf183bdf15"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fceebbff.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "class RecentlyUsedContainer(typing.Generic[_KT, _VT], typing.MutableMapping[_KT, _VT]):" ascii
        $s1 = "class HTTPHeaderDict(typing.MutableMapping[str, str]):" ascii
        $s2 = "    def __init__(self, headers: ValidHTTPHeaderSource | None = None, **kwargs: str):" ascii
        $s3 = "    def extend(self, *args: ValidHTTPHeaderSource, **kwargs: str) -> None:" ascii
        $s4 = "    # We can only import Protocol if TYPE_CHECKING because it's a development" ascii
        $s5 = "    dispose_func: typing.Callable[[_VT], None] | None" ascii
        $s6 = "    def items(self) -> HTTPHeaderDictItemView:  # type: ignore[override]" ascii
        $s7 = "__all__ = [\"RecentlyUsedContainer\", \"HTTPHeaderDict\"]" ascii
        $s8 = "    def _copy_from(self, other: HTTPHeaderDict) -> None:" ascii
        $s9 = "class HTTPHeaderDictItemView(set[tuple[str, str]]):" ascii
        $s10 = "    def __iter__(self) -> typing.Iterator[tuple[str, str]]:" ascii
        $s11 = "    _container: typing.OrderedDict[_KT, _VT]" ascii
    condition:
        filesize < 1048576 and 12 of them
}
