package ui;

import crypto.HashUtils;
import crypto.RSAUtils;
import crypto.SymmetricCrypto;
import java.awt.*;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.io.*;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;
import javax.swing.*;

public class MainFrame extends JFrame {
    // 组件定义
    private JComboBox<String> hashAlgBox;
    private JComboBox<String> symAlgBox;
    private JTextArea inputText;
    private JTextArea outputText;
    private JTextArea rsaKeyTextArea; // 完整RSA密钥展示区域
    private JButton fileSelectBtn;
    private JButton encryptSignBtn;
    private JButton decryptVerifyBtn;
    private JButton exportBtn;
    private JButton genRSAKeyBtn;
    private JLabel statusLabel;
    private JLabel inputLabel;
    private JLabel outputLabel;
    private JLabel rsaKeyLabel;

    // 密钥存储（初始为null）
    private KeyPair keyPairA = null;
    private KeyPair keyPairB = null;
    private String currentSymKey;
    private String currentEncSymKey;
    private String currentEncData;
    private String currentPlainText;
    private String currentHash;
    private String currentVerifyResult;

    public MainFrame() {
        initUI();
        initKeyDisplay(); // 初始显示提示信息，不生成密钥
    }

    // 初始化UI
    private void initUI() {
        setTitle("255456密码学大作业");
        setSize(1200, 700);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setLayout(new BorderLayout(10, 10));
        setLocationRelativeTo(null);

        // 顶部算法选择面板
        JPanel topPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 15, 10));
        topPanel.add(new JLabel("哈希算法："));
        hashAlgBox = new JComboBox<>(new String[]{"MD5", "SHA-1", "SHA-256"});
        topPanel.add(hashAlgBox);

        topPanel.add(new JLabel("对称加密算法："));
        symAlgBox = new JComboBox<>(new String[]{"DES", "AES"});
        topPanel.add(symAlgBox);

        genRSAKeyBtn = new JButton("生成新RSA密钥对");
        genRSAKeyBtn.setFont(new Font("宋体", Font.PLAIN, 12));
        topPanel.add(genRSAKeyBtn);

        fileSelectBtn = new JButton("选择文件");
        topPanel.add(fileSelectBtn);
        add(topPanel, BorderLayout.NORTH);

        // 中间面板：输入区 + 密钥展示区 + 输出区
        JPanel centerPanel = new JPanel(new GridLayout(1, 3, 10, 10));
        centerPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // 1. 输入区域
        JPanel inputPanel = new JPanel(new BorderLayout(5, 5));
        inputLabel = new JLabel("输入框（明文/文件内容）：");
        inputLabel.setFont(new Font("宋体", Font.PLAIN, 12));
        inputPanel.add(inputLabel, BorderLayout.NORTH);

        inputText = new JTextArea("请输入明文/选择文件...");
        inputText.setForeground(Color.GRAY);
        inputText.setFont(new Font("宋体", Font.PLAIN, 13));
        inputText.addFocusListener(new FocusAdapter() {
            @Override
            public void focusGained(FocusEvent evt) {
                if (inputText.getText().equals("请输入明文/选择文件...")) {
                    inputText.setText("");
                    inputText.setForeground(Color.BLACK);
                }
            }

            @Override
            public void focusLost(FocusEvent evt) {
                if (inputText.getText().trim().isEmpty()) {
                    inputText.setText("请输入明文/选择文件...");
                    inputText.setForeground(Color.GRAY);
                }
            }
        });
        inputPanel.add(new JScrollPane(inputText), BorderLayout.CENTER);
        centerPanel.add(inputPanel);

        // 2. RSA密钥展示区域
        JPanel rsaKeyPanel = new JPanel(new BorderLayout(5, 5));
        rsaKeyLabel = new JLabel("完整RSA密钥对：");
        rsaKeyLabel.setFont(new Font("宋体", Font.PLAIN, 12));
        rsaKeyPanel.add(rsaKeyLabel, BorderLayout.NORTH);

        rsaKeyTextArea = new JTextArea();
        rsaKeyTextArea.setEditable(false);
        rsaKeyTextArea.setFont(new Font("等线", Font.PLAIN, 11));
        rsaKeyTextArea.setLineWrap(true);
        rsaKeyTextArea.setWrapStyleWord(true);
        rsaKeyPanel.add(new JScrollPane(rsaKeyTextArea), BorderLayout.CENTER);
        centerPanel.add(rsaKeyPanel);

        // 3. 输出区域
        JPanel outputPanel = new JPanel(new BorderLayout(5, 5));
        outputLabel = new JLabel("输出框（加密/解密结果）：");
        outputLabel.setFont(new Font("宋体", Font.PLAIN, 12));
        outputPanel.add(outputLabel, BorderLayout.NORTH);

        outputText = new JTextArea("输出结果将显示在这里...");
        outputText.setEditable(false);
        outputText.setFont(new Font("宋体", Font.PLAIN, 13));
        outputText.setLineWrap(true);
        outputText.setWrapStyleWord(true);
        outputPanel.add(new JScrollPane(outputText), BorderLayout.CENTER);
        centerPanel.add(outputPanel);

        add(centerPanel, BorderLayout.CENTER);

        // 底部按钮面板
        JPanel bottomPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 20, 10));
        encryptSignBtn = new JButton("加密+签名");
        decryptVerifyBtn = new JButton("解密+验签");
        exportBtn = new JButton("导出结果到文件");
        exportBtn.setEnabled(false);
        statusLabel = new JLabel("状态：请先点击“生成新RSA密钥对”按钮生成密钥");
        statusLabel.setFont(new Font("宋体", Font.PLAIN, 12));

        bottomPanel.add(encryptSignBtn);
        bottomPanel.add(decryptVerifyBtn);
        bottomPanel.add(exportBtn);
        bottomPanel.add(statusLabel);
        add(bottomPanel, BorderLayout.SOUTH);

        bindEvents();
    }

    // 初始显示密钥提示信息
    private void initKeyDisplay() {
        rsaKeyTextArea.setText("⚠️ 尚未生成RSA密钥对\n请点击顶部“生成新RSA密钥对”按钮生成密钥后再进行操作");
    }

    // 更新完整RSA密钥展示（处理null情况）
    private void updateRSAKeyDisplay() {
        if (keyPairA == null || keyPairB == null) {
            initKeyDisplay();
            return;
        }

        try {
            // 处理A的密钥（去掉=）
            String aPubKey = RSAUtils.publicKeyToString(keyPairA.getPublic());
            byte[] aPubBytes = Base64.getDecoder().decode(aPubKey);
            String aPubNoPadding = Base64.getEncoder().withoutPadding().encodeToString(aPubBytes);

            String aPriKey = RSAUtils.privateKeyToString(keyPairA.getPrivate());
            byte[] aPriBytes = Base64.getDecoder().decode(aPriKey);
            String aPriNoPadding = Base64.getEncoder().withoutPadding().encodeToString(aPriBytes);

            // 处理B的密钥（去掉=）
            String bPubKey = RSAUtils.publicKeyToString(keyPairB.getPublic());
            byte[] bPubBytes = Base64.getDecoder().decode(bPubKey);
            String bPubNoPadding = Base64.getEncoder().withoutPadding().encodeToString(bPubBytes);

            String bPriKey = RSAUtils.privateKeyToString(keyPairB.getPrivate());
            byte[] bPriBytes = Base64.getDecoder().decode(bPriKey);
            String bPriNoPadding = Base64.getEncoder().withoutPadding().encodeToString(bPriBytes);

            // 拼接完整密钥文本
            StringBuilder keyText = new StringBuilder();
            keyText.append("===== 发送方（A）密钥对 =====\n");
            keyText.append("公钥：\n").append(formatKey(aPubNoPadding)).append("\n\n");
            keyText.append("私钥：\n").append(formatKey(aPriNoPadding)).append("\n\n");
            keyText.append("===== 接收方（B）密钥对 =====\n");
            keyText.append("公钥：\n").append(formatKey(bPubNoPadding)).append("\n\n");
            keyText.append("私钥：\n").append(formatKey(bPriNoPadding)).append("\n");

            rsaKeyTextArea.setText(keyText.toString());
        } catch (Exception e) {
            rsaKeyTextArea.setText("密钥展示失败：" + e.getMessage());
            e.printStackTrace();
        }
    }

    // 绑定所有事件
    private void bindEvents() {
        // 选择文件事件
        fileSelectBtn.addActionListener(e -> {
            // 检查密钥是否存在
            if (keyPairA == null || keyPairB == null) {
                JOptionPane.showMessageDialog(this,
                        "⚠️ 尚未生成RSA密钥对\n请先点击“生成新RSA密钥对”按钮生成密钥",
                        "操作提示",
                        JOptionPane.INFORMATION_MESSAGE);
                return;
            }

            JFileChooser fileChooser = new JFileChooser();
            int result = fileChooser.showOpenDialog(this);
            if (result == JFileChooser.APPROVE_OPTION) {
                File file = fileChooser.getSelectedFile();
                try (FileInputStream fis = new FileInputStream(file)) {
                    if (file.length() > 1024 * 1024 * 5) {
                        JOptionPane.showMessageDialog(this,
                                "文件过大（最大支持5MB）",
                                "提示",
                                JOptionPane.WARNING_MESSAGE);
                        return;
                    }
                    byte[] data = new byte[(int) file.length()];
                    int bytesRead = fis.read(data);
                    if (bytesRead != file.length()) {
                        throw new IOException("文件读取不完整");
                    }
                    inputText.setText(new String(data));
                    inputText.setForeground(Color.BLACK);
                    statusLabel.setText("状态：已加载文件：" + file.getName());
                } catch (Exception ex) {
                    String msg = "文件读取失败：" + ex.getMessage();
                    statusLabel.setText(msg);
                    JOptionPane.showMessageDialog(this, msg, "错误", JOptionPane.ERROR_MESSAGE);
                    ex.printStackTrace();
                }
            }
        });

        // 加密+签名事件（先检查密钥）
        encryptSignBtn.addActionListener(e -> {
            // 检查密钥是否存在
            if (keyPairA == null || keyPairB == null) {
                JOptionPane.showMessageDialog(this,
                        "⚠️ 尚未生成RSA密钥对\n请先点击“生成新RSA密钥对”按钮生成密钥",
                        "操作提示",
                        JOptionPane.INFORMATION_MESSAGE);
                return;
            }

            try {
                String plainText = inputText.getText().trim();
                if (plainText.isEmpty() || plainText.equals("请输入明文/选择文件...")) {
                    JOptionPane.showMessageDialog(this, "请输入明文或选择文件！", "提示", JOptionPane.WARNING_MESSAGE);
                    return;
                }
                byte[] plainData = plainText.getBytes();
                String hashAlg = (String) hashAlgBox.getSelectedItem();
                String symAlg = (String) symAlgBox.getSelectedItem();

                if (hashAlg == null || symAlg == null) {
                    JOptionPane.showMessageDialog(this, "请选择加密算法！", "提示", JOptionPane.WARNING_MESSAGE);
                    return;
                }

                // 1. 计算Hash值
                byte[] hashData = HashUtils.calculateHash(plainData, hashAlg);
                currentHash = HashUtils.bytesToHex(hashData);

                // 2. A私钥签名Hash值（无填充）
                PrivateKey rsaPriA = keyPairA.getPrivate();
                byte[] signData = RSAUtils.sign(hashData, rsaPriA);
                String signStr = Base64.getEncoder().withoutPadding().encodeToString(signData);

                // 3. 组合明文+签名
                byte[] combineData = new byte[plainData.length + signData.length];
                System.arraycopy(plainData, 0, combineData, 0, plainData.length);
                System.arraycopy(signData, 0, combineData, plainData.length, signData.length);

                // 4. 生成对称密钥（无填充）
                int keySize = symAlg.equals("AES") ? 128 : 56;
                SecureRandom random = new SecureRandom();
                byte[] seed = random.generateSeed(16);
                javax.crypto.SecretKey symKey = SymmetricCrypto.generateKey(symAlg, keySize, seed);
                currentSymKey = Base64.getEncoder().withoutPadding().encodeToString(symKey.getEncoded());

                // 5. 对称加密组合数据（无填充）
                byte[] symEncData = SymmetricCrypto.encrypt(combineData, symKey, symAlg);
                currentEncData = Base64.getEncoder().withoutPadding().encodeToString(symEncData);

                // 6. B公钥加密对称密钥（无填充）
                PublicKey rsaPubB = keyPairB.getPublic();
                byte[] encSymKey = RSAUtils.encryptByPublicKey(symKey.getEncoded(), rsaPubB);
                currentEncSymKey = Base64.getEncoder().withoutPadding().encodeToString(encSymKey);

                // 7. 格式化输出
                StringBuilder output = new StringBuilder();
                output.append("===== 加密签名结果 =====\n");
                output.append("发送方（A）的公钥：\n").append(formatKey(getPubNoPadding(keyPairA.getPublic()))).append("\n\n");
                output.append("接收方（B）的公钥：\n").append(formatKey(getPubNoPadding(keyPairB.getPublic()))).append("\n\n");
                output.append("消息的Hash值（").append(hashAlg).append("）：\n").append(currentHash).append("\n\n");
                output.append("Hash加密（A私钥签名）结果：\n").append(formatLongString(signStr)).append("\n\n");
                output.append("对称密钥（").append(symAlg).append("）：\n").append(currentSymKey).append("\n\n");
                output.append("对称密钥加密得到的密文：\n").append(formatLongString(currentEncData)).append("\n\n");
                output.append("B的公钥加密对称密钥得到的密文：\n").append(formatLongString(currentEncSymKey)).append("\n");

                outputText.setText(output.toString());
                statusLabel.setText("状态：加密+签名完成");
                exportBtn.setEnabled(true);

            } catch (Exception ex) {
                String msg = "加密签名失败：" + ex.getMessage();
                statusLabel.setText(msg);
                JOptionPane.showMessageDialog(this, msg, "错误", JOptionPane.ERROR_MESSAGE);
                ex.printStackTrace();
            }
        });

        // 解密+验签事件（先检查密钥）
        decryptVerifyBtn.addActionListener(e -> {
            // 检查密钥是否存在
            if (keyPairA == null || keyPairB == null) {
                JOptionPane.showMessageDialog(this,
                        "⚠️ 尚未生成RSA密钥对\n请先点击“生成新RSA密钥对”按钮生成密钥",
                        "操作提示",
                        JOptionPane.INFORMATION_MESSAGE);
                return;
            }

            try {
                String output = outputText.getText();
                if (output.equals("输出结果将显示在这里...") || !output.contains("===== 加密签名结果 =====")) {
                    JOptionPane.showMessageDialog(this, "请先执行加密+签名操作！", "提示", JOptionPane.WARNING_MESSAGE);
                    return;
                }

                if (currentEncSymKey == null || currentEncData == null) {
                    JOptionPane.showMessageDialog(this, "加密数据不完整，请重新执行加密操作！", "提示", JOptionPane.WARNING_MESSAGE);
                    return;
                }

                String encSymKeyStr = currentEncSymKey.replace("\n", "");
                String encDataStr = currentEncData.replace("\n", "");
                String symAlg = (String) symAlgBox.getSelectedItem();
                String hashAlg = (String) hashAlgBox.getSelectedItem();

                if (hashAlg == null || symAlg == null) {
                    JOptionPane.showMessageDialog(this, "请选择加密算法！", "提示", JOptionPane.WARNING_MESSAGE);
                    return;
                }

                // 1. B私钥解密对称密钥（标准Decoder）
                PrivateKey rsaPriB = keyPairB.getPrivate();
                byte[] symKeyBytes = RSAUtils.decryptByPrivateKey(Base64.getDecoder().decode(encSymKeyStr), rsaPriB);
                String decryptedSymKey = Base64.getEncoder().withoutPadding().encodeToString(symKeyBytes);
                javax.crypto.SecretKey symKey = SymmetricCrypto.bytesToKey(symKeyBytes, symAlg);

                // 2. 对称解密组合数据（标准Decoder）
                byte[] symEncData = Base64.getDecoder().decode(encDataStr);
                byte[] combineData = SymmetricCrypto.decrypt(symEncData, symKey, symAlg);

                // 3. 拆分明文和签名
                int signLen = 256;
                if (combineData.length < signLen) {
                    throw new IllegalArgumentException("解密后的数据长度异常，可能被篡改");
                }
                byte[] plainData = new byte[combineData.length - signLen];
                byte[] signData = new byte[signLen];
                System.arraycopy(combineData, 0, plainData, 0, plainData.length);
                System.arraycopy(combineData, plainData.length, signData, 0, signLen);
                currentPlainText = new String(plainData);

                // 4. 计算明文Hash值
                byte[] hashData = HashUtils.calculateHash(plainData, hashAlg);
                String decryptedHash = HashUtils.bytesToHex(hashData);

                // 5. A公钥验签
                PublicKey rsaPubA = keyPairA.getPublic();
                boolean verify = RSAUtils.verifySign(hashData, signData, rsaPubA);
                currentVerifyResult = verify ? "✅ 签名验证成功（数据未被篡改）" : "❌ 签名验证失败（数据已被篡改）";

                // 6. 格式化输出（去掉=）
                StringBuilder outputSb = new StringBuilder();
                outputSb.append("===== 解密验签结果 =====\n");

                // B的私钥（无填充）
                String bPriNoPadding = getPriNoPadding(keyPairB.getPrivate());
                outputSb.append("接收方（B）的私钥：\n").append(formatKey(bPriNoPadding)).append("\n\n");

                outputSb.append("B用自己的私钥解密得到对称密钥：\n").append(decryptedSymKey).append("\n\n");

                // 密文结果（签名无填充）
                String signDataNoPadding = Base64.getEncoder().withoutPadding().encodeToString(signData);
                outputSb.append("B用对称密钥解密密文得到的结果：\n").append(currentPlainText).append(" ").append(signDataNoPadding).append("\n\n");

                outputSb.append("B分割后得到的明文：\n").append(currentPlainText).append("\n\n");
                outputSb.append("B用A的公钥验证得到的Hash值：\n").append(decryptedHash).append("\n\n");
                outputSb.append("原始消息的Hash值：\n").append(currentHash).append("\n\n");
                outputSb.append("验签结果：\n").append(currentVerifyResult).append("\n");

                outputText.setText(outputSb.toString());
                statusLabel.setText("状态：解密+验签完成，验签结果：" + (verify ? "成功" : "失败"));
                exportBtn.setEnabled(true);

            } catch (Exception ex) {
                String msg = "解密验签失败：" + ex.getMessage();
                statusLabel.setText(msg);
                JOptionPane.showMessageDialog(this, msg, "错误", JOptionPane.ERROR_MESSAGE);
                ex.printStackTrace();
            }
        });

        // 导出结果事件（先检查密钥）
        exportBtn.addActionListener(e -> {
            // 检查密钥是否存在
            if (keyPairA == null || keyPairB == null) {
                JOptionPane.showMessageDialog(this,
                        "⚠️ 尚未生成RSA密钥对\n请先点击“生成新RSA密钥对”按钮生成密钥",
                        "操作提示",
                        JOptionPane.INFORMATION_MESSAGE);
                return;
            }

            JFileChooser fileChooser = new JFileChooser();
            fileChooser.setDialogTitle("选择导出文件路径");
            fileChooser.setSelectedFile(new File("加密解密结果.txt"));
            int result = fileChooser.showSaveDialog(this);
            if (result == JFileChooser.APPROVE_OPTION) {
                File exportFile = fileChooser.getSelectedFile();
                if (exportFile.exists()) {
                    int confirm = JOptionPane.showConfirmDialog(this,
                            "文件已存在，是否覆盖？",
                            "确认",
                            JOptionPane.YES_NO_OPTION);
                    if (confirm != JOptionPane.YES_OPTION) {
                        return;
                    }
                }
                try (BufferedWriter writer = new BufferedWriter(new FileWriter(exportFile))) {
                    writer.write("===== 加密解密工具 - 导出结果 =====\n");
                    writer.write("导出时间：" + new java.util.Date() + "\n");
                    writer.write("使用算法：哈希=" + hashAlgBox.getSelectedItem() + "，对称加密=" + symAlgBox.getSelectedItem() + "\n\n");
                    writer.write("【完整RSA密钥对】\n");
                    writer.write(rsaKeyTextArea.getText() + "\n\n");
                    writer.write("【加密/解密结果】\n");
                    writer.write(outputText.getText());
                    writer.flush();
                    JOptionPane.showMessageDialog(this, "导出成功！文件路径：\n" + exportFile.getAbsolutePath(), "成功", JOptionPane.INFORMATION_MESSAGE);
                    statusLabel.setText("状态：已导出结果到文件");
                } catch (Exception ex) {
                    String msg = "导出失败：" + ex.getMessage();
                    JOptionPane.showMessageDialog(this, msg, "错误", JOptionPane.ERROR_MESSAGE);
                    statusLabel.setText(msg);
                    ex.printStackTrace();
                }
            }
        });

        // 生成新RSA密钥对事件（核心：手动生成密钥）
        genRSAKeyBtn.addActionListener(e -> {
            try {
                // 生成新的2048位RSA密钥对
                keyPairA = RSAUtils.generateKeyPair(2048);
                keyPairB = RSAUtils.generateKeyPair(2048);

                // 更新密钥展示区域
                updateRSAKeyDisplay();

                // 密钥摘要（简化展示）
                String aPubShort = getPubNoPadding(keyPairA.getPublic()).substring(0, 30) + "...";
                String bPubShort = getPubNoPadding(keyPairB.getPublic()).substring(0, 30) + "...";

                statusLabel.setText("状态：已生成新RSA密钥对（A公钥：" + aPubShort + "）");
                JOptionPane.showMessageDialog(this,
                        "✅ 新RSA密钥对生成成功（2048位）\n" +
                                "A公钥摘要：" + aPubShort + "\n" +
                                "B公钥摘要：" + bPubShort,
                        "生成成功",
                        JOptionPane.INFORMATION_MESSAGE);

            } catch (Exception ex) {
                String msg = "生成RSA密钥对失败：" + ex.getMessage();
                statusLabel.setText(msg);
                JOptionPane.showMessageDialog(this, msg, "错误", JOptionPane.ERROR_MESSAGE);
                ex.printStackTrace();
            }
        });
    }

    // 辅助方法：格式化密钥（每行64字符）
    private String formatKey(String key) {
        StringBuilder formatted = new StringBuilder();
        for (int i = 0; i < key.length(); i += 64) {
            int end = Math.min(i + 64, key.length());
            formatted.append(key.substring(i, end)).append("\n");
        }
        return formatted.toString().trim();
    }

    // 辅助方法：格式化长字符串
    private String formatLongString(String longStr) {
        if (longStr == null || longStr.isEmpty()) {
            return "";
        }
        StringBuilder formatted = new StringBuilder();
        for (int i = 0; i < longStr.length(); i += 64) {
            int end = Math.min(i + 64, longStr.length());
            formatted.append(longStr.substring(i, end)).append("\n");
        }
        return formatted.toString().trim();
    }

    // 辅助方法：获取无填充的公钥字符串
    private String getPubNoPadding(PublicKey publicKey) {
        try {
            String pubKey = RSAUtils.publicKeyToString(publicKey);
            byte[] pubBytes = Base64.getDecoder().decode(pubKey);
            return Base64.getEncoder().withoutPadding().encodeToString(pubBytes);
        } catch (Exception e) {
            return "公钥处理失败";
        }
    }

    // 辅助方法：获取无填充的私钥字符串
    private String getPriNoPadding(PrivateKey privateKey) {
        try {
            String priKey = RSAUtils.privateKeyToString(privateKey);
            byte[] priBytes = Base64.getDecoder().decode(priKey);
            return Base64.getEncoder().withoutPadding().encodeToString(priBytes);
        } catch (Exception e) {
            return "私钥处理失败";
        }
    }

    // 主方法启动程序
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            new MainFrame().setVisible(true);
        });
    }
}