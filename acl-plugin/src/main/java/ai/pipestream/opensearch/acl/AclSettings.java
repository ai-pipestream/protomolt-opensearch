package ai.pipestream.opensearch.acl;

import java.util.List;
import java.util.function.Function;

import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Setting.Property;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;

/**
 * Settings read by the ACL filter plugin.
 */
public final class AclSettings {

    /** Marks an index as ACL protected. Set when the index is created and fixed afterwards. */
    public static final Setting<Boolean> INDEX_ACL_ENABLED =
            Setting.boolSetting("index.protomolt.acl.enabled", false, Property.IndexScope, Property.Final);

    /** Keyword field holding the principal keys that grant read access. */
    public static final Setting<String> ALLOW_FIELD =
            Setting.simpleString("protomolt.acl.allow_field", "acl_allow", Property.NodeScope);

    /** Keyword field holding the principal keys that are refused access. */
    public static final Setting<String> DENY_FIELD =
            Setting.simpleString("protomolt.acl.deny_field", "acl_deny", Property.NodeScope);

    /** Nested field holding the gates, each of which must grant access. */
    public static final Setting<String> GATES_FIELD =
            Setting.simpleString("protomolt.acl.gates_field", "acl_gates", Property.NodeScope);

    /** Keyword sub-field of a gate holding the principal keys that pass the gate. */
    public static final Setting<String> GATE_ALLOW_FIELD =
            Setting.simpleString("protomolt.acl.gate_allow_field", "allow", Property.NodeScope);

    /** Boolean field that is true when the document's ACL was read completely. */
    public static final Setting<String> COMPLETE_FIELD =
            Setting.simpleString("protomolt.acl.complete_field", "acl_complete", Property.NodeScope);

    /** How long a node keeps a caller's stored keys before reading them again; zero reads them on every request. */
    public static final Setting<TimeValue> PRINCIPALS_CACHE_TTL = Setting.timeSetting(
            "protomolt.acl.principals.cache_ttl", TimeValue.timeValueSeconds(30), TimeValue.ZERO, Property.NodeScope);

    /** How many callers' stored keys a node keeps at most. */
    public static final Setting<Long> PRINCIPALS_CACHE_MAX_ENTRIES = Setting.longSetting(
            "protomolt.acl.principals.cache_max_entries", 100_000L, 0L, Property.NodeScope);

    /** Scores on the index use term statistics of the documents open to everyone only. Can be changed at any time. */
    public static final Setting<Boolean> INDEX_STRICT_SCORING = Setting.boolSetting(
            "index.protomolt.acl.strict_scoring.enabled", false, Property.IndexScope, Property.Dynamic);

    /** Principal keys that every caller of the index holds. Can be changed at any time. */
    public static final Setting<List<String>> INDEX_PUBLIC_KEYS = Setting.listSetting(
            "index.protomolt.acl.strict_scoring.public_keys", List.of("public:public"), Function.identity(),
            Property.IndexScope, Property.Dynamic);

    /** How many per-segment term counts a node keeps for strict scoring; zero counts on every search. */
    public static final Setting<Long> STRICT_SCORING_CACHE_MAX_TERMS = Setting.longSetting(
            "protomolt.acl.strict_scoring.cache_max_terms", 100_000L, 0L, Property.NodeScope);

    private AclSettings() {
    }

    /**
     * Returns every setting the plugin registers.
     *
     * @return the settings
     */
    public static List<Setting<?>> all() {
        return List.of(INDEX_ACL_ENABLED, ALLOW_FIELD, DENY_FIELD, GATES_FIELD, GATE_ALLOW_FIELD, COMPLETE_FIELD,
                PRINCIPALS_CACHE_TTL, PRINCIPALS_CACHE_MAX_ENTRIES, INDEX_STRICT_SCORING, INDEX_PUBLIC_KEYS,
                STRICT_SCORING_CACHE_MAX_TERMS);
    }

    /**
     * Reads the ACL field names from node settings.
     *
     * @param settings node settings
     * @return the field names
     */
    public static AclFields fields(Settings settings) {
        return new AclFields(
                ALLOW_FIELD.get(settings),
                DENY_FIELD.get(settings),
                GATES_FIELD.get(settings),
                GATE_ALLOW_FIELD.get(settings),
                COMPLETE_FIELD.get(settings));
    }
}
