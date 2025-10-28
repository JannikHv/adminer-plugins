<?php

final class AdminerLoginServers extends Adminer\Plugin
{
    /** @param array[] $servers */
    function __construct(private readonly array $servers)
    {
        try {
            $appSecret = $this->getAuthAppSecret();
            $this->verifyAppSecret($appSecret);

            $key = $this->getAuthServerKey();
            $this->selectServerByKey($key);
        } catch (\Throwable $error) {
            if ($_SERVER['REQUEST_METHOD'] === 'POST' && !Adminer\verify_token()) {
                $this->exitWithError($error);
            }
        }
    }

    private function verifyAppSecret(string $appSecret): void
    {
        $appSecretEnv = $_ENV['APP_SECRET'] ?? null;

        if (!is_string($appSecretEnv)) {
            throw new \Error('Missing app secret environment variable');
        }

        if ($appSecret !== $appSecretEnv) {
            throw new \Error('Missing app secret does not match');
        }
    }

    private function getAuthAppSecret(): string
    {
        $appSecret = $_POST['auth']['custom_app_secret'] ?? null;

        if (!is_string($appSecret)) {
            throw new \Error('Missing app secret');
        }

        return $appSecret;
    }

    private function getAuthServerKey(): string
    {
        $key = $_POST['auth']['custom_server_key'] ?? null;

        if (!is_string($key)) {
            throw new \Error('Missing server key');
        }

        return $key;
    }

    private function selectServerByKey(string $key): void
    {
        if (!array_key_exists($key, $this->servers)) {
            throw new \Error(sprintf('Invalid server key: %s', $key));
        }

        $server = $this->servers[$key];

        $_POST['auth']['driver'] = $server['driver'] ?? null;
        $_POST['auth']['server'] = $server['server'] ?? null;
        $_POST['auth']['username'] = $server['username'] ?? null;
        $_POST['auth']['password'] = $server['password'] ?? null;
        $_POST['auth']['db'] = $server['db'] ?? null;
        $_SESSION['custom_active_server'] = $key;
    }

    function navigation(string $missing): void
    {
        if ($missing === 'auth') return;
        if (!($activeServer = $_SESSION['custom_active_server'] ?? false)) return;

        echo sprintf('<center><h2>%s</h2></center>', htmlspecialchars($activeServer));
        echo '<br />';
    }

    function loginFormField(string $name, string $heading, string $value): string
    {
        if ($name !== 'driver') return '';

        $html = <<<HTML
<tr>
    <th>Server</th>
    <td>
        <select style="width: 100%%;" required="required" name="auth[custom_server_key]">%s</select>
    </td>
</tr>

<tr>
    <th>App-Secret</th>
    <td>
        <input required="required" type="password" name="auth[custom_app_secret]">
    </td>
</tr>
HTML;

        return sprintf($html, implode('', $this->getServerSelectOptions()));
    }

    private function getServerSelectOptions(): array
    {
        $options = ['<option value="" disabled="disabled" selected>Bitte Server auswählen</option>'];

        foreach ($this->servers as $serverName => $_) {
            $options[] = sprintf('<option value="%s">%s</option>', htmlspecialchars($serverName), htmlspecialchars($serverName));
        }

        return $options;
    }

    private function exitWithError(\Throwable $error): void
    {
        echo sprintf('<div>Fehler: %s</div>', $error->getMessage());
        echo '<a href="/">Zurück</a>';
        die();
    }
}

return new AdminerLoginServers([
    'Server 01' => ['driver' => 'pgsql', 'server' => 'localhost:5432', 'username' => 'postgres', 'password' => 'password', 'db' => 'example_db'],
    'Server 02' => ['driver' => 'pgsql', 'server' => 'localhost:5433', 'username' => 'postgres', 'password' => 'password', 'db' => 'example_db'],
    'Server 03' => ['driver' => 'pgsql', 'server' => 'localhost:5434', 'username' => 'postgres', 'password' => 'password', 'db' => 'example_db'],
]);
