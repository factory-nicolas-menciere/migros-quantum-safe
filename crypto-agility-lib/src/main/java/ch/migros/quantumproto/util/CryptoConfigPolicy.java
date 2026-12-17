package ch.migros.quantumproto.util;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import ch.migros.quantumproto.hybrid.NestedAlgorithmSpec;

/**
 * Start-up guard for the signature algorithm settings in crypto_config.ini.
 * A setting is refused when none of its components is quantum-safe, unless the
 * same file sets {@value #OVERRIDE_KEY} = true.
 */
public final class CryptoConfigPolicy {
    public static final String OVERRIDE_KEY = "ALLOW_CLASSICAL_ONLY";

    private CryptoConfigPolicy() {
    }

    /**
     * @param sigAlgName an atomic, composite or nested algorithm name, using syntax
     *                   as described in {@link AlgorithmNameUtils}
     * @return true if no component of the algorithm is quantum-safe
     * @throws UnsupportedOperationException if a component is not a supported
     *                                       signature algorithm
     */
    public static boolean isClassicalOnly(String sigAlgName) {
        String name = sigAlgName.trim();
        List<String> components;
        if (AlgorithmNameUtils.isCompositeName(name)) {
            components = AlgorithmNameUtils.getCompositeAlgorithmSpec(name).getAlgorithmNames();
        } else if (AlgorithmNameUtils.isNestedName(name)) {
            NestedAlgorithmSpec spec = AlgorithmNameUtils.getNestedAlgorithmSpec(name);
            components = List.of(spec.getOuterAlgorithmName(), spec.getInnerAlgorithmName());
        } else {
            components = List.of(name);
        }

        for (String component : components) {
            String keyAlg = AlgorithmNameUtils.mapSigToKeyAlgorithmName(component);
            if (keyAlg.equals("Falcon") || keyAlg.equals("DILITHIUM"))
                return false;
        }
        return true;
    }

    /**
     * Logs the configured algorithms and refuses classical-only ones.
     *
     * @param sigAlgs setting name to signature algorithm name
     * @param config  the loaded crypto_config.ini, read for {@value #OVERRIDE_KEY}
     * @throws IllegalStateException if a setting is missing, or classical-only
     *                               without the override
     */
    public static void enforce(Map<String, String> sigAlgs, Properties config) {
        System.out.println("Configured signature algorithms: " + sigAlgs);

        List<String> classical = new ArrayList<>();
        for (Map.Entry<String, String> setting : sigAlgs.entrySet()) {
            String value = setting.getValue();
            if (value == null || value.isBlank())
                throw new IllegalStateException(setting.getKey() + " is not set");
            if (isClassicalOnly(value))
                classical.add(setting.getKey() + "=" + value.trim());
        }
        if (classical.isEmpty())
            return;

        if ("true".equalsIgnoreCase(config.getProperty(OVERRIDE_KEY, "").trim())) {
            System.out.println("WARNING: classical-only algorithms allowed by " + OVERRIDE_KEY + ": " + classical);
            return;
        }
        throw new IllegalStateException("classical-only algorithms " + classical + " are not allowed; set "
                + OVERRIDE_KEY + " = true in crypto_config.ini to allow them");
    }
}
