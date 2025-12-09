import javax.swing.*;
import ui.MainFrame;

public class Main {
    public static void main(String[] args) {
        // Swing界面需在事件调度线程中运行
        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame();
            frame.setVisible(true);
        });
    }
}