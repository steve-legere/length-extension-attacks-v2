import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import integration.BurpIntegration;

/**
 * Entry point for the Burp Suite extension.
 *
 * <p>Implements the Montoya API's {@link BurpExtension} interface, allowing Burp Suite to discover
 * and initialize the extension.
 *
 * <p>Delegates application initialization and component registration to {@link BurpIntegration},
 * keeping the extension entry point independent of application implementation details.
 *
 * @see BurpExtension
 * @see BurpIntegration
 */
public class Extension implements BurpExtension {

    /**
     * Initializes the extension when loaded by Burp Suite.
     *
     * <p>Creates the Burp integration component and delegates application initialization and
     * registration to it.
     *
     * @param montoyaApi the Montoya API instance provided by Burp Suite
     */
    @Override
    public void initialize(MontoyaApi montoyaApi) {
        BurpIntegration integration = new BurpIntegration(montoyaApi);
        integration.register();
    }
}
