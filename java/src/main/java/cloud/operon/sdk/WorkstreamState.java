package cloud.operon.sdk;

/**
 * Workstream state definition.
 */
public record WorkstreamState(
    String id,
    String name,
    String status,
    String sourceCode,
    boolean slaClockStart,
    boolean slaClockStop
) {
}
