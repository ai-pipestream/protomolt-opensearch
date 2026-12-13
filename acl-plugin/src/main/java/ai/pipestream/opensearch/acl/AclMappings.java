package ai.pipestream.opensearch.acl;

import java.util.Map;

import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;

/** Validates the indexed ACL contract used by search filters. */
final class AclMappings {

    private AclMappings() {
    }

    static String rejection(IndexMetadata index, AclFields fields) {
        if (index.mapping() == null) {
            return "ACL protected indices need explicit mappings for allow, deny, gates and complete";
        }
        Map<String, Object> mapping = XContentHelper.convertToMap(XContentType.JSON.xContent(),
                index.mapping().source().string(), false);
        Object raw = mapping.get("properties");
        if (!(raw instanceof Map<?, ?>) && mapping.get("_doc") instanceof Map<?, ?> document) {
            raw = document.get("properties");
        }
        if (!(raw instanceof Map<?, ?>)) {
            return "ACL protected indices need explicit mappings for allow, deny, gates and complete";
        }
        Map<?, ?> properties = (Map<?, ?>) raw;
        String allow = keyword(properties.get(fields.allow()), fields.allow());
        if (allow != null) {
            return allow;
        }
        String deny = keyword(properties.get(fields.deny()), fields.deny());
        if (deny != null) {
            return deny;
        }
        if (!(properties.get(fields.complete()) instanceof Map<?, ?> complete)
                || !"boolean".equals(complete.get("type"))) {
            return fields.complete() + " must be a boolean field on ACL protected indices";
        }
        if (!(properties.get(fields.gates()) instanceof Map<?, ?> gates) || !"nested".equals(gates.get("type"))) {
            return fields.gates() + " must be a nested field on ACL protected indices";
        }
        if (!(gates.get("properties") instanceof Map<?, ?> gateProperties)) {
            return fields.gateAllowPath() + " must be a keyword field with the lowercase normalizer";
        }
        return keyword(gateProperties.get(fields.gateAllow()), fields.gateAllowPath());
    }

    private static String keyword(Object candidate, String name) {
        if (!(candidate instanceof Map<?, ?> field) || !"keyword".equals(field.get("type"))
                || !"lowercase".equals(field.get("normalizer"))) {
            return name + " must be a keyword field with the lowercase normalizer on ACL protected indices";
        }
        return null;
    }
}
