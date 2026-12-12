package ui;

import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import logic.LengthExtensionService;

/**
 * Provides a standalone preview of the length extension interface without requiring a running
 * instance of Burp Suite.
 */
public final class LengthExtensionPanelPreview {

    private LengthExtensionPanelPreview() {}

    /**
     * Launches the standalone GUI preview on the Swing Event Dispatch Thread.
     *
     * @param args unused command-line arguments
     */
    public static void main(String[] args) {
        SwingUtilities.invokeLater(
                () -> {
                    JFrame frame = new JFrame("Length Extension - Development Preview");

                    frame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
                    LengthExtensionService service = new LengthExtensionService();

                    frame.setContentPane(new LengthExtensionPanel(service));

                    frame.pack();
                    frame.setLocationRelativeTo(null);
                    frame.setVisible(true);
                });
    }
}
