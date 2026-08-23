"""Version extractor registry."""

from __future__ import annotations

from techspecter.versioning.extractor import TechnologyVersionExtractor
from techspecter.versioning.extractors import (
    AlpineVersionExtractor,
    AngularJsVersionExtractor,
    AngularVersionExtractor,
    AntDesignVersionExtractor,
    ApexChartsVersionExtractor,
    AstroVersionExtractor,
    AxiosVersionExtractor,
    BackboneVersionExtractor,
    BootstrapVersionExtractor,
    BulmaVersionExtractor,
    ChakraUiVersionExtractor,
    ChartJsVersionExtractor,
    CKEditorVersionExtractor,
    CodeMirrorVersionExtractor,
    CoreJsVersionExtractor,
    D3VersionExtractor,
    DayJsVersionExtractor,
    EChartsVersionExtractor,
    EmberVersionExtractor,
    EsbuildVersionExtractor,
    FoundationVersionExtractor,
    GatsbyVersionExtractor,
    HighlightJsVersionExtractor,
    HighchartsVersionExtractor,
    InfernoVersionExtractor,
    JQueryVersionExtractor,
    LeafletVersionExtractor,
    LitVersionExtractor,
    LodashVersionExtractor,
    MapboxGlVersionExtractor,
    MaterialUiVersionExtractor,
    MonacoVersionExtractor,
    MomentVersionExtractor,
    NextJsVersionExtractor,
    NuxtVersionExtractor,
    OpenLayersVersionExtractor,
    ParcelVersionExtractor,
    PixiJsVersionExtractor,
    PrismVersionExtractor,
    PreactVersionExtractor,
    QuillVersionExtractor,
    QwikVersionExtractor,
    ReactVersionExtractor,
    ReactDOMVersionExtractor,
    RemixVersionExtractor,
    RollupVersionExtractor,
    RxJsVersionExtractor,
    SemanticUiVersionExtractor,
    SnowpackVersionExtractor,
    SolidJsVersionExtractor,
    StimulusVersionExtractor,
    SvelteVersionExtractor,
    SwcVersionExtractor,
    TailwindVersionExtractor,
    ThreeJsVersionExtractor,
    TinyMceVersionExtractor,
    TurbopackVersionExtractor,
    UiKitVersionExtractor,
    UnderscoreVersionExtractor,
    ViteVersionExtractor,
    VueVersionExtractor,
    WebpackVersionExtractor,
    WordPressVersionExtractor,
    ZoneJsVersionExtractor,
)


def build_default_registry() -> tuple[dict[str, TechnologyVersionExtractor], frozenset[str]]:
    """Register all built-in technology version extractors."""
    instances: list[TechnologyVersionExtractor] = [
        ReactVersionExtractor(),
        ReactDOMVersionExtractor(),
        NextJsVersionExtractor(),
        AngularVersionExtractor(),
        AngularJsVersionExtractor(),
        VueVersionExtractor(),
        JQueryVersionExtractor(),
        BootstrapVersionExtractor(),
        TailwindVersionExtractor(),
        MaterialUiVersionExtractor(),
        LeafletVersionExtractor(),
        WebpackVersionExtractor(),
        ViteVersionExtractor(),
        TurbopackVersionExtractor(),
        LodashVersionExtractor(),
        AxiosVersionExtractor(),
        D3VersionExtractor(),
        MomentVersionExtractor(),
        ChartJsVersionExtractor(),
        DayJsVersionExtractor(),
        ThreeJsVersionExtractor(),
        RxJsVersionExtractor(),
        SvelteVersionExtractor(),
        SolidJsVersionExtractor(),
        PreactVersionExtractor(),
        EmberVersionExtractor(),
        BackboneVersionExtractor(),
        UnderscoreVersionExtractor(),
        AlpineVersionExtractor(),
        LitVersionExtractor(),
        QwikVersionExtractor(),
        RemixVersionExtractor(),
        AstroVersionExtractor(),
        GatsbyVersionExtractor(),
        NuxtVersionExtractor(),
        RollupVersionExtractor(),
        ParcelVersionExtractor(),
        EsbuildVersionExtractor(),
        SwcVersionExtractor(),
        AntDesignVersionExtractor(),
        ChakraUiVersionExtractor(),
        SemanticUiVersionExtractor(),
        BulmaVersionExtractor(),
        FoundationVersionExtractor(),
        UiKitVersionExtractor(),
        HighchartsVersionExtractor(),
        EChartsVersionExtractor(),
        ApexChartsVersionExtractor(),
        MapboxGlVersionExtractor(),
        OpenLayersVersionExtractor(),
        MonacoVersionExtractor(),
        PrismVersionExtractor(),
        HighlightJsVersionExtractor(),
        CodeMirrorVersionExtractor(),
        TinyMceVersionExtractor(),
        QuillVersionExtractor(),
        CKEditorVersionExtractor(),
        StimulusVersionExtractor(),
        SnowpackVersionExtractor(),
        CoreJsVersionExtractor(),
        ZoneJsVersionExtractor(),
        PixiJsVersionExtractor(),
        InfernoVersionExtractor(),
        WordPressVersionExtractor(),
    ]
    registry: dict[str, TechnologyVersionExtractor] = {}
    primary_ids: set[str] = set()
    for extractor in instances:
        registry[extractor.technology_id] = extractor
        primary_ids.add(extractor.technology_id)
        for alias in extractor.aliases:
            registry[alias.lower()] = extractor
    return registry, frozenset(primary_ids)


class VersionExtractorRegistry:
    """Lookup table for technology-specific version extractors."""

    def __init__(self, extractors: dict[str, TechnologyVersionExtractor] | None = None) -> None:
        """Initialize registry."""
        if extractors is None:
            registry, primary_ids = build_default_registry()
            self._extractors = registry
            self._primary_ids = primary_ids
        else:
            self._extractors = extractors
            self._primary_ids = frozenset(
                {ext.technology_id for ext in extractors.values()},
            )

    def get(self, technology_id: str) -> TechnologyVersionExtractor | None:
        """Return extractor for a technology id or alias."""
        return self._extractors.get(technology_id.lower().strip())

    def register(self, extractor: TechnologyVersionExtractor) -> None:
        """Register an extractor."""
        self._extractors[extractor.technology_id] = extractor
        self._primary_ids = frozenset(set(self._primary_ids) | {extractor.technology_id})
        for alias in extractor.aliases:
            self._extractors[alias.lower()] = extractor

    @property
    def supported_technology_ids(self) -> frozenset[str]:
        """Return primary technology ids with dedicated extractors."""
        return self._primary_ids
