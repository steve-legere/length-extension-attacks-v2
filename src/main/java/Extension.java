import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import integration.BurpIntegration;

public class Extension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi montoyaApi) {

        BurpIntegration integration = new BurpIntegration(montoyaApi);
        integration.register();
    }
}
