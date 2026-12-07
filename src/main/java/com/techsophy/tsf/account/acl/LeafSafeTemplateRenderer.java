package com.techsophy.tsf.account.acl;

import org.springframework.stereotype.Component;
import org.stringtemplate.v4.Interpreter;
import org.stringtemplate.v4.ST;
import org.stringtemplate.v4.STErrorListener;
import org.stringtemplate.v4.STGroup;
import org.stringtemplate.v4.misc.STMessage;
import org.stringtemplate.v4.misc.STNoSuchPropertyException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Renders {@code additionalDetails} templates <strong>leaf-by-leaf</strong>: the JSON tree is never serialized to text
 * and re-parsed, so a rendered value (even one containing {@code "}, {@code }} or {@code ,}) can only ever change the
 * content of its own string leaf, never the JSON structure.
 *
 * <p>The StringTemplate engine is hardened: reflection-based property access on arbitrary objects (the classic SSTI
 * gadget route, e.g. {@code <request.username.class>}) is disabled so templates can only read keys of the
 * {@code request} map; any compile or runtime template error throws {@link AclTemplateException}.</p>
 *
 * <p>A leaf that consists of exactly one {@code <request.path>} expression resolving to a list (for example
 * {@code <request.roles>}) is emitted as a real JSON array instead of a joined string.</p>
 */
@Component
public class LeafSafeTemplateRenderer {

    static final char LEFT = '<';
    static final char RIGHT = '>';
    static final int MAX_DEPTH = 4;
    static final int MAX_LEAF_LENGTH = 1024;
    static final int MAX_RENDERED_LENGTH = 4096;

    private static final Pattern WHOLE_VALUE =
            Pattern.compile("^\\s*<request\\.([A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)*)>\\s*$");

    private static final STErrorListener THROWING_LISTENER = new STErrorListener() {
        @Override
        public void compileTimeError(STMessage msg) {
            throw new AclTemplateException("template compile error: " + msg);
        }

        @Override
        public void runTimeError(STMessage msg) {
            throw new AclTemplateException("template runtime error: " + msg);
        }

        @Override
        public void IOError(STMessage msg) {
            throw new AclTemplateException("template I/O error: " + msg);
        }

        @Override
        public void internalError(STMessage msg) {
            throw new AclTemplateException("template internal error: " + msg);
        }
    };

    /** Replaces the default reflective adaptor: only Map keys (handled by the Map adaptor) are readable. */
    private static final org.stringtemplate.v4.ModelAdaptor<Object> NO_REFLECTION =
            (Interpreter interp, ST self, Object model, Object property, String propertyName) -> {
                throw new STNoSuchPropertyException(null, model, propertyName);
            };

    /**
     * Renders every string leaf of {@code details} against {@code requestModel} (the {@code request} template root).
     *
     * @throws AclTemplateException on any template error, unsupported value type or depth/size violation
     */
    public Map<String, Object> render(Map<String, Object> details, Map<String, Object> requestModel) {
        if (details == null) {
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> rendered = (Map<String, Object>) renderValue(details, requestModel, 1);
        return rendered;
    }

    /** Compiles and dry-runs every template in {@code details}; used at ACL write time. */
    public void validate(Map<String, Object> details, Map<String, Object> sampleRequestModel) {
        render(details, sampleRequestModel);
    }

    private Object renderValue(Object value, Map<String, Object> model, int depth) {
        if (depth > MAX_DEPTH + 1) {
            throw new AclTemplateException("additionalDetails exceeds maximum depth of " + MAX_DEPTH);
        }
        if (value == null || value instanceof Boolean || value instanceof Number) {
            return value;
        }
        if (value instanceof String text) {
            return renderLeaf(text, model);
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new AclTemplateException("additionalDetails keys must be strings");
                }
                out.put(key, renderValue(entry.getValue(), model, depth + 1));
            }
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object element : list) {
                out.add(renderValue(element, model, depth + 1));
            }
            return out;
        }
        throw new AclTemplateException("unsupported additionalDetails value type: " + value.getClass().getSimpleName());
    }

    private Object renderLeaf(String template, Map<String, Object> model) {
        if (template.length() > MAX_LEAF_LENGTH) {
            throw new AclTemplateException("template leaf exceeds " + MAX_LEAF_LENGTH + " characters");
        }
        if (template.indexOf(LEFT) < 0) {
            return template;
        }
        Matcher whole = WHOLE_VALUE.matcher(template);
        if (whole.matches()) {
            return resolvePath(model, whole.group(1));
        }
        STGroup group = newGroup();
        ST st = new ST(group, template);
        st.add("request", model);
        String out = st.render();
        if (out.length() > MAX_RENDERED_LENGTH) {
            throw new AclTemplateException("rendered value exceeds " + MAX_RENDERED_LENGTH + " characters");
        }
        return out;
    }

    private static Object resolvePath(Map<String, Object> model, String path) {
        Object current = model;
        for (String segment : path.split("\\.")) {
            if (!(current instanceof Map<?, ?> map)) {
                throw new AclTemplateException("cannot resolve 'request." + path + "'");
            }
            current = map.get(segment);
            if (current == null) {
                return "";
            }
        }
        if (current instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object element : list) {
                out.add(element instanceof Number || element instanceof Boolean ? element : String.valueOf(element));
            }
            return out;
        }
        if (current instanceof Map<?, ?>) {
            throw new AclTemplateException("'request." + path + "' is an object; reference a leaf or a list");
        }
        return String.valueOf(current);
    }

    private static STGroup newGroup() {
        STGroup group = new STGroup(LEFT, RIGHT);
        group.registerModelAdaptor(Object.class, NO_REFLECTION);
        group.setListener(THROWING_LISTENER);
        return group;
    }
}
