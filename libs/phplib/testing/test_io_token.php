<?php
// test_io_token.php - loxberry_io.php with Authmethod "token" (#1211).
// Offline: the LBAuth transport is replaced by a fake. Only the token path is
// covered - the Basic Auth path uses curl directly and is unchanged.
//   LBHOMEDIR=/tmp/iotokenhome php test_io_token.php

$fails = 0; $count = 0;
function t_is($got, $exp, $name) {
	global $fails, $count;
	$count++;
	if ($got === $exp) { echo "ok $count - $name\n"; return; }
	$fails++;
	echo "not ok $count - $name (got " . var_export($got, true) . ", expected " . var_export($exp, true) . ")\n";
}

$home = getenv("LBHOMEDIR");
if (!$home || strpos($home, "/tmp/") !== 0) {
	fwrite(STDERR, "Refusing to run without a throwaway LBHOMEDIR below /tmp\n");
	exit(2);
}
@mkdir("$home/config/system", 0755, true);
@mkdir("$home/data/system", 0755, true);
file_put_contents("$home/config/system/general.json", <<<'GENERALJSON'
{
  "Base": { "Lang": "de", "Version": "4.0.0.15" },
  "Miniserver": {
    "1": {
      "Name": "MS Basic", "Ipaddress": "192.0.2.10",
      "Admin": "loxberry", "Pass": "secret",
      "Port": 80, "Porthttps": 443, "Preferhttps": 0
    },
    "2": {
      "Name": "MS Token", "Ipaddress": "192.0.2.11",
      "Admin": "loxberry", "Pass": "secret",
      "Port": 80, "Porthttps": 443, "Preferhttps": 0,
      "Authmethod": "TOKEN"
    }
  }
}
GENERALJSON
);

set_include_path(dirname(__DIR__) . PATH_SEPARATOR . get_include_path());
require_once dirname(__DIR__) . "/loxberry_io.php";
require_once dirname(__DIR__) . "/loxberry_auth.php";

LBAuth::$store_file = "$home/data/system/tokens.json";
@unlink(LBAuth::$store_file);

$ms = LBSystem::get_miniservers();
t_is($ms[1]['Authmethod'], 'basicauth', 'ohne Schlüssel: basicauth');
t_is($ms[2]['Authmethod'], 'token', 'TOKEN wird zu token');

$KEY = str_repeat('0123456789abcdef', 4);
$calls = array();
$cmdmode = 'ok';
LBAuth::$transport = function ($url, $opts) use (&$calls, &$cmdmode, $KEY) {
	$calls[] = $url;
	if (preg_match('#/jdev/cfg/api$#', $url)) {
		return array(200, '{"LL": { "control": "dev/cfg/api", "value": "{\'snr\': \'AA:BB:CC:00:11:22\', \'version\':\'17.3.11.23\'}", "Code": "200"}}', '200 OK');
	}
	if (strpos($url, '/jdev/sys/getkey2/') !== false) {
		return array(200, '{"LL":{"control":"dev/sys/getkey2","code":"200","value":{"key":"' . $KEY . '","salt":"41B0A8F1","hashAlg":"SHA256"}}}', '200 OK');
	}
	if (strpos($url, '/jdev/sys/gettoken/') !== false) {
		return array(200, '{"LL":{"control":"dev/sys/gettoken","code":"200","value":{"token":"tokIO","key":"' . $KEY . '","validUntil":999999999,"tokenRights":1924}}}', '200 OK');
	}
	if (strpos($url, '/dev/sps/io/') !== false) {
		if ($cmdmode === '404') { return array(404, '<html>404</html>', '404 Not Found'); }
		if ($cmdmode === '403') { return array(403, '<html>403</html>', '403 Forbidden'); }
		return array(200, '<LL control="dev/sps/io/VI1/42" value="42" Code="200"/>', '200 OK');
	}
	return array(404, 'not found', '404 Not Found');
};

list($v, $c, $raw) = mshttp_call(2, '/dev/sps/io/VI1/42');
t_is($v, '42', 'mshttp_call MS2: Wert über Token');
t_is($c, '200', 'mshttp_call MS2: Code');
$cmd = array_values(preg_grep('#/dev/sps/io/#', $calls));
t_is((bool)preg_match('#^http://192\.0\.2\.11:80/dev/sps/io/VI1/42\?autht=[0-9a-f]{64}&user=loxberry$#', $cmd[0]), true, 'signierte URL ohne Passwort');
t_is(strpos(implode(' ', $calls), 'secret'), false, 'Passwort steht in keiner URL');

list($body, $info) = mshttp_call2(2, '/dev/sps/io/VI1/42');
t_is(strpos($body, 'value="42"') !== false, true, 'mshttp_call2 MS2: Inhalt');
t_is($info['code'], 200, 'mshttp_call2 MS2: code');
t_is($info['error'], 0, 'mshttp_call2 MS2: error 0');
t_is($info['authmethod'], 'token', 'mshttp_call2 MS2: authmethod');

$cmdmode = '404';
list($body, $info) = mshttp_call2(2, '/dev/sps/io/GIBTSNICHT/1');
t_is($body, null, '404: kein Inhalt');
t_is($info['code'], 404, '404 wird durchgereicht');

// Dateisystem und Statistik: gleich Basic Auth, LBAuth wird nicht gefragt
$cmdmode = 'ok';
foreach (array('/dev/fslist/prog', '/dev/fsget/log/def.log', 'dev/fslist/log', '/jdev/fslist/prog', '/stats', '/stats/', '/stats/abc.201301.xml') as $p) {
	$calls = array();
	t_is(_token_request(2, $p, 5), null, "$p: Basic Auth");
	t_is(count($calls), 0, "$p: LBAuth wird nicht gefragt");
}
t_is(is_array(_token_request(2, '/dev/sps/io/statsVI/1', 5)), true, 'statsVI bleibt beim Token');

// 403 vom Befehl: Rückfall auf Basic Auth
$cmdmode = '403';
t_is(_token_request(2, '/dev/sps/io/VI1/7', 5), null, '403: Rückfall auf Basic Auth');

echo "1..$count\n";
exit($fails ? 1 : 0);
