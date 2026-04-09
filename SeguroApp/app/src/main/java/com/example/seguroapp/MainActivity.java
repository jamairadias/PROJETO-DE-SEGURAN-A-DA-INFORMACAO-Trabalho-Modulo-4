package com.example.seguroapp;

import androidx.appcompat.app.AppCompatActivity;
import android.os.Bundle;
import android.widget.*;
import android.content.SharedPreferences;

import androidx.security.crypto.*;

import java.io.*;
import java.security.MessageDigest;

import okhttp3.*;

public class MainActivity extends AppCompatActivity {

    SharedPreferences securePrefs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        //  Segurança (comentar para testes se necessário)
        boolean ambienteInseguro = isRooted() || isTampered();

        if (ambienteInseguro) {
            Toast.makeText(this, "Ambiente inseguro!", Toast.LENGTH_LONG).show();

            // Só bloqueia em produção
            // finish();
        }

        setContentView(R.layout.activity_main);

        //  Componentes da tela
        EditText inputNome = findViewById(R.id.inputNome);
        EditText inputRA = findViewById(R.id.inputRA);
        TextView txt = findViewById(R.id.textInfo);
        TextView statusSSL = findViewById(R.id.textStatusSSL);

        Button salvar = findViewById(R.id.btnSalvar);
        Button recuperar = findViewById(R.id.btnRecuperar);
        Button ssl = findViewById(R.id.btnSSL);

        //  Armazenamento criptografado
        try {
            MasterKey key = new MasterKey.Builder(this)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build();

            securePrefs = EncryptedSharedPreferences.create(
                    this,
                    "secure",
                    key,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            );
        } catch (Exception e) {
            e.printStackTrace();
            Toast.makeText(this, "Erro ao iniciar segurança", Toast.LENGTH_LONG).show();
        }

        //  Salvar dados
        salvar.setOnClickListener(v -> {

            if (securePrefs == null) {
                Toast.makeText(this, "Erro de segurança!", Toast.LENGTH_SHORT).show();
                return;
            }

            String nome = inputNome.getText().toString().trim();
            String ra = inputRA.getText().toString().trim();

            if (nome.isEmpty() || ra.isEmpty()) {
                Toast.makeText(this, "Preencha todos os campos!", Toast.LENGTH_SHORT).show();
                return;
            }

            securePrefs.edit()
                    .putString("nome", nome)
                    .putString("ra", ra)
                    .apply();

            Toast.makeText(this, "Salvo com segurança!", Toast.LENGTH_SHORT).show();
        });

        //  Recuperar dados
        recuperar.setOnClickListener(v -> {

            if (securePrefs == null) {
                Toast.makeText(this, "Erro de segurança!", Toast.LENGTH_SHORT).show();
                return;
            }

            String nome = securePrefs.getString("nome", "N/A");
            String ra = securePrefs.getString("ra", "N/A");

            txt.setText(nome + " - " + ra);
        });

        //  SSL Pinning
        ssl.setOnClickListener(v -> testSSL(statusSSL));
    }

    //  SSL Pinning melhorado
    private void testSSL(TextView statusView) {

        statusView.setText("Testando conexão segura...");

        CertificatePinner pinner = new CertificatePinner.Builder()
                .add("google.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                .build();

        OkHttpClient client = new OkHttpClient.Builder()
                .certificatePinner(pinner)
                .build();

        Request req = new Request.Builder()
                .url("https://google.com")
                .build();

        client.newCall(req).enqueue(new Callback() {

            @Override
            public void onFailure(Call call, IOException e) {

                runOnUiThread(() -> {

                    String mensagem;

                    if (e.getMessage() != null && e.getMessage().toLowerCase().contains("pin")) {
                        mensagem = " Bloqueado (SSL Pinning funcionando)";
                    } else {
                        mensagem = " Erro de rede";
                    }

                    statusView.setText(mensagem);
                    Toast.makeText(MainActivity.this, mensagem, Toast.LENGTH_LONG).show();
                });
            }

            @Override
            public void onResponse(Call call, Response response) {

                runOnUiThread(() -> {

                    String mensagem = " Seguro!\nHTTP " + response.code();

                    statusView.setText(mensagem);
                    Toast.makeText(MainActivity.this, "Conexão segura!", Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    //  Root detection
    private boolean isRooted() {
        String[] paths = {"/system/bin/su", "/system/xbin/su"};
        for (String p : paths) {
            if (new File(p).exists()) return true;
        }
        return false;
    }

    //  Anti-tampering
    private boolean isTampered() {
        try {
            String path = getPackageManager()
                    .getApplicationInfo(getPackageName(), 0).sourceDir;

            InputStream is = new FileInputStream(path);
            MessageDigest md = MessageDigest.getInstance("SHA-256");

            byte[] buffer = new byte[8192];
            int read;

            while ((read = is.read(buffer)) != -1) {
                md.update(buffer, 0, read);
            }

            StringBuilder hash = new StringBuilder();
            for (byte b : md.digest()) {
                hash.append(String.format("%02X", b));
            }

            return !hash.toString().equals("ABC123");

        } catch (Exception e) {
            return true;
        }
    }
}