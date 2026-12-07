package cloud.operon.sdk;

import cloud.operon.sdk.Observations.ObservationCapabilities;
import cloud.operon.sdk.Observations.ObservationCatalogEntry;
import cloud.operon.sdk.Observations.ObservationResource;
import cloud.operon.sdk.Observations.ObservationSystemCatalogEntry;

import java.util.List;

/** The name, capture settings, and catalogs for the credential's Workstream. */
public record WorkstreamConfiguration(
    String workstreamId,
    String name,
    ObservationCapabilities capabilities,
    List<ObservationCatalogEntry> states,
    List<ObservationSystemCatalogEntry> systems,
    List<ObservationCatalogEntry> movementReasons,
    List<ObservationCatalogEntry> decisionTypes,
    List<ObservationCatalogEntry> decisionReasons,
    List<ObservationResource> resources
) {
    /** Resolves mapped states in System order, skipping unknown State IDs. */
    public List<ObservationCatalogEntry> statesForSystem(String systemId) {
        return Observations.statesForSystem(systemId, states, systems);
    }
}
