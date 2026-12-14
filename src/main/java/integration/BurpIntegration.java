package integration;

import burp.api.montoya.MontoyaApi;
import logic.LengthExtensionService;
import ui.LengthExtensionPanel;

/**
 * Manages the registration and integration of application components with Burp Suite through the
 * Montoya API.
 *
 * <p>Acts as the application's composition root, responsible for instantiating components,
 * injecting dependencies, registering user interface components, and logging initialization status.
 *
 * <p>This class isolates Burp-specific functionality from the application logic and user interface
 * implementations.
 */
public class BurpIntegration {

    private final MontoyaApi api;

    /**
     * Creates a Burp integration instance using the supplied Montoya API.
     *
     * @param api the Montoya API instance provided by Burp Suite
     */
    public BurpIntegration(MontoyaApi api) {
        this.api = api;
    }

    /**
     * Registers the extension and its graphical interface with Burp Suite.
     *
     * <p>Creates the application service, initializes the length extension panel, applies Burp's
     * visual theme, and registers the custom suite tab.
     */
    public void register() {
        api.extension().setName("Length Extension Attacks V2");

        LengthExtensionService service = new LengthExtensionService();
        LengthExtensionPanel panel = new LengthExtensionPanel(service);

        api.userInterface().applyThemeToComponent(panel);

        api.userInterface().registerSuiteTab("LEA", panel);

        api.logging().logToOutput("Length Extension Attacks extension initialized successfully.");
    }
}
