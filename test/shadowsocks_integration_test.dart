import 'package:flutter_test/flutter_test.dart';
import 'package:flux/models/server_node.dart';
import 'package:flux/services/subscription_service.dart';

void main() {
  group('Shadowsocks - Clash Config Parsing', () {
    test('parses basic Shadowsocks node from Clash config', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS Tokyo',
        'server': '203.0.113.10',
        'port': 8388,
        'cipher': 'aes-256-gcm',
        'password': 'my-secret-password',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.protocol, 'shadowsocks');
      expect(node.name, 'SS Tokyo');
      expect(node.address, '203.0.113.10');
      expect(node.port, 8388);
      expect(node.uuid, 'my-secret-password');
      expect(node.security, 'aes-256-gcm');
    });

    test('parses Shadowsocks node with aes-128-gcm cipher', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS Singapore',
        'server': '198.51.100.5',
        'port': 443,
        'cipher': 'aes-128-gcm',
        'password': 'pass-128',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.protocol, 'shadowsocks');
      expect(node.security, 'aes-128-gcm');
      expect(node.uuid, 'pass-128');
      expect(node.port, 443);
    });

    test('parses Shadowsocks node with chacha20-ietf-poly1305 cipher', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS HK ChaCha',
        'server': '192.0.2.100',
        'port': 12345,
        'cipher': 'chacha20-ietf-poly1305',
        'password': 'chacha-pass',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.protocol, 'shadowsocks');
      expect(node.security, 'chacha20-ietf-poly1305');
      expect(node.uuid, 'chacha-pass');
    });

    test('preserves rawConfig from Clash config', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS Raw',
        'server': '10.0.0.1',
        'port': 9999,
        'cipher': 'aes-256-gcm',
        'password': 'raw-pass',
        'udp': true,
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.rawConfig, isNotNull);
      expect(node.rawConfig!['type'], 'ss');
      expect(node.rawConfig!['udp'], true);
      expect(node.rawConfig!['password'], 'raw-pass');
    });

    test('handles port provided as string', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS StringPort',
        'server': '10.0.0.2',
        'port': '1080',
        'cipher': 'aes-256-gcm',
        'password': 'pass',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.port, 1080);
    });

    test('handles missing cipher gracefully', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS NoCipher',
        'server': '10.0.0.3',
        'port': 8388,
        'password': 'no-cipher-pass',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.protocol, 'shadowsocks');
      expect(node.security, isNull);
    });

    test('handles missing password gracefully', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS NoPass',
        'server': '10.0.0.4',
        'port': 8388,
        'cipher': 'aes-256-gcm',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.protocol, 'shadowsocks');
      expect(node.uuid, isNull);
    });

    test('handles missing name with default', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'server': '10.0.0.5',
        'port': 8388,
        'cipher': 'aes-256-gcm',
        'password': 'p',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.name, 'Unknown');
    });

    test('handles missing server with empty string', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS NoServer',
        'port': 8388,
        'cipher': 'aes-256-gcm',
        'password': 'p',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.address, '');
    });

    test('handles missing port with default zero', () {
      final config = <String, dynamic>{
        'type': 'ss',
        'name': 'SS NoPort',
        'server': '10.0.0.6',
        'cipher': 'aes-256-gcm',
        'password': 'p',
      };

      final node = ServerNode.fromClashConfig(config);

      expect(node.port, 0);
    });
  });

  group('Shadowsocks - V2Ray Config Generation', () {
    test('generates correct V2Ray outbound config', () {
      final node = ServerNode(
        name: 'SS Test',
        address: '203.0.113.10',
        port: 8388,
        protocol: 'shadowsocks',
        uuid: 'my-password',
        security: 'aes-256-gcm',
      );

      final config = node.toV2rayConfig();

      expect(config['protocol'], 'shadowsocks');
      final servers = config['settings']['servers'] as List;
      expect(servers.length, 1);
      expect(servers[0]['address'], '203.0.113.10');
      expect(servers[0]['port'], 8388);
      expect(servers[0]['password'], 'my-password');
      expect(servers[0]['method'], 'aes-256-gcm');
      expect(servers[0]['uot'], true);
    });

    test('defaults method to aes-128-gcm when security is null', () {
      final node = ServerNode(
        name: 'SS Default',
        address: '10.0.0.1',
        port: 443,
        protocol: 'shadowsocks',
        uuid: 'pass',
      );

      final config = node.toV2rayConfig();

      final servers = config['settings']['servers'] as List;
      expect(servers[0]['method'], 'aes-128-gcm');
    });

    test('defaults password to empty string when uuid is null', () {
      final node = ServerNode(
        name: 'SS NullPass',
        address: '10.0.0.2',
        port: 443,
        protocol: 'shadowsocks',
      );

      final config = node.toV2rayConfig();

      final servers = config['settings']['servers'] as List;
      expect(servers[0]['password'], '');
    });

    test('generates config with chacha20-ietf-poly1305', () {
      final node = ServerNode(
        name: 'SS ChaCha',
        address: '192.0.2.100',
        port: 12345,
        protocol: 'shadowsocks',
        uuid: 'chacha-pass',
        security: 'chacha20-ietf-poly1305',
      );

      final config = node.toV2rayConfig();

      final servers = config['settings']['servers'] as List;
      expect(servers[0]['method'], 'chacha20-ietf-poly1305');
      expect(servers[0]['password'], 'chacha-pass');
    });

    test('does not include streamSettings for Shadowsocks', () {
      final node = ServerNode(
        name: 'SS NoStream',
        address: '10.0.0.3',
        port: 8388,
        protocol: 'shadowsocks',
        uuid: 'pass',
        security: 'aes-256-gcm',
      );

      final config = node.toV2rayConfig();

      expect(config.containsKey('streamSettings'), isFalse);
    });

    test('enables UDP over TCP (uot) by default', () {
      final node = ServerNode(
        name: 'SS UoT',
        address: '10.0.0.4',
        port: 8388,
        protocol: 'shadowsocks',
        uuid: 'pass',
        security: 'aes-256-gcm',
      );

      final config = node.toV2rayConfig();

      final servers = config['settings']['servers'] as List;
      expect(servers[0]['uot'], isTrue);
    });
  });

  group('Shadowsocks - End-to-End Clash Config to V2Ray Config', () {
    test('full pipeline: Clash config -> ServerNode -> V2Ray outbound', () {
      final clashConfig = <String, dynamic>{
        'type': 'ss',
        'name': 'US Shadowsocks',
        'server': '198.51.100.50',
        'port': 8388,
        'cipher': 'aes-256-gcm',
        'password': 'e2e-password',
      };

      final node = ServerNode.fromClashConfig(clashConfig);
      final v2rayConfig = node.toV2rayConfig();

      expect(v2rayConfig['protocol'], 'shadowsocks');
      final servers = v2rayConfig['settings']['servers'] as List;
      expect(servers[0]['address'], '198.51.100.50');
      expect(servers[0]['port'], 8388);
      expect(servers[0]['password'], 'e2e-password');
      expect(servers[0]['method'], 'aes-256-gcm');
    });

    test('full pipeline preserves all AEAD cipher types', () {
      final ciphers = [
        'aes-128-gcm',
        'aes-256-gcm',
        'chacha20-ietf-poly1305',
      ];

      for (final cipher in ciphers) {
        final config = <String, dynamic>{
          'type': 'ss',
          'name': 'SS $cipher',
          'server': '10.0.0.1',
          'port': 8388,
          'cipher': cipher,
          'password': 'pass',
        };

        final node = ServerNode.fromClashConfig(config);
        final v2ray = node.toV2rayConfig();

        final servers = v2ray['settings']['servers'] as List;
        expect(servers[0]['method'], cipher,
            reason: 'Cipher $cipher should be preserved through the pipeline');
      }
    });

    test('full pipeline with multiple SS nodes from Clash YAML', () {
      final configs = [
        <String, dynamic>{
          'type': 'ss',
          'name': 'SS Node 1',
          'server': '10.0.0.1',
          'port': 8388,
          'cipher': 'aes-256-gcm',
          'password': 'pass1',
        },
        <String, dynamic>{
          'type': 'ss',
          'name': 'SS Node 2',
          'server': '10.0.0.2',
          'port': 8389,
          'cipher': 'chacha20-ietf-poly1305',
          'password': 'pass2',
        },
        <String, dynamic>{
          'type': 'ss',
          'name': 'SS Node 3',
          'server': '10.0.0.3',
          'port': 443,
          'cipher': 'aes-128-gcm',
          'password': 'pass3',
        },
      ];

      final nodes = configs.map((c) => ServerNode.fromClashConfig(c)).toList();
      expect(nodes.length, 3);

      for (var i = 0; i < nodes.length; i++) {
        expect(nodes[i].protocol, 'shadowsocks');
        final v2ray = nodes[i].toV2rayConfig();
        expect(v2ray['protocol'], 'shadowsocks');
        final servers = v2ray['settings']['servers'] as List;
        expect(servers[0]['address'], configs[i]['server']);
        expect(servers[0]['port'], int.parse(configs[i]['port'].toString()));
        expect(servers[0]['password'], configs[i]['password']);
        expect(servers[0]['method'], configs[i]['cipher']);
      }
    });
  });

  group('Shadowsocks - Subscription Parsing', () {
    late SubscriptionService service;

    setUp(() {
      service = SubscriptionService();
    });

    test('parseNodes handles Clash YAML with Shadowsocks proxies', () {
      const yaml = '''
proxies:
  - type: ss
    name: SS-JP
    server: 203.0.113.10
    port: 8388
    cipher: aes-256-gcm
    password: yaml-pass
  - type: ss
    name: SS-US
    server: 198.51.100.5
    port: 443
    cipher: chacha20-ietf-poly1305
    password: yaml-pass-2
''';

      final nodes = service.parseNodes(yaml);

      expect(nodes.length, 2);
      expect(nodes[0].protocol, 'shadowsocks');
      expect(nodes[0].name, 'SS-JP');
      expect(nodes[0].address, '203.0.113.10');
      expect(nodes[0].port, 8388);
      expect(nodes[0].uuid, 'yaml-pass');
      expect(nodes[0].security, 'aes-256-gcm');

      expect(nodes[1].protocol, 'shadowsocks');
      expect(nodes[1].name, 'SS-US');
      expect(nodes[1].address, '198.51.100.5');
      expect(nodes[1].port, 443);
      expect(nodes[1].uuid, 'yaml-pass-2');
      expect(nodes[1].security, 'chacha20-ietf-poly1305');
    });

    test('parseNodes handles mixed protocol Clash YAML', () {
      const yaml = '''
proxies:
  - type: vmess
    name: VMess Node
    server: 10.0.0.1
    port: 443
    uuid: test-uuid
    alterId: 0
    cipher: auto
  - type: ss
    name: SS Node
    server: 10.0.0.2
    port: 8388
    cipher: aes-256-gcm
    password: ss-pass
  - type: trojan
    name: Trojan Node
    server: 10.0.0.3
    port: 443
    password: trojan-pass
''';

      final nodes = service.parseNodes(yaml);

      expect(nodes.length, 3);

      final ssNode = nodes.firstWhere((n) => n.protocol == 'shadowsocks');
      expect(ssNode.name, 'SS Node');
      expect(ssNode.address, '10.0.0.2');
      expect(ssNode.port, 8388);
      expect(ssNode.uuid, 'ss-pass');
      expect(ssNode.security, 'aes-256-gcm');
    });

    test('downloadSubscription returns ss:// link as-is', () async {
      const ssLink = 'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server:8388#SS%20Node';

      final result = await service.downloadSubscription(ssLink);

      expect(result, ssLink);
    });
  });

  group('Shadowsocks - Data Transfer Config Validation', () {
    test('V2Ray config contains single server entry for data routing', () {
      final node = ServerNode(
        name: 'SS Single',
        address: '203.0.113.10',
        port: 8388,
        protocol: 'shadowsocks',
        uuid: 'data-pass',
        security: 'aes-256-gcm',
      );

      final config = node.toV2rayConfig();
      final servers = config['settings']['servers'] as List;

      expect(servers, hasLength(1));
      expect(servers[0], containsPair('address', '203.0.113.10'));
      expect(servers[0], containsPair('port', 8388));
      expect(servers[0], containsPair('password', 'data-pass'));
      expect(servers[0], containsPair('method', 'aes-256-gcm'));
      expect(servers[0], containsPair('uot', true));
    });

    test('V2Ray config structure matches Xray Shadowsocks outbound format', () {
      final node = ServerNode(
        name: 'SS Format',
        address: '10.0.0.1',
        port: 443,
        protocol: 'shadowsocks',
        uuid: 'format-pass',
        security: 'aes-128-gcm',
      );

      final config = node.toV2rayConfig();

      expect(config, isA<Map<String, dynamic>>());
      expect(config, contains('protocol'));
      expect(config, contains('settings'));
      expect(config['settings'], contains('servers'));
      expect(config['settings']['servers'], isA<List>());
      expect(config['settings']['servers'][0], isA<Map<String, dynamic>>());

      final server = config['settings']['servers'][0] as Map<String, dynamic>;
      expect(server, contains('address'));
      expect(server, contains('port'));
      expect(server, contains('password'));
      expect(server, contains('method'));
      expect(server, contains('uot'));
    });

    test('Shadowsocks config is distinct from other protocol configs', () {
      final ssNode = ServerNode(
        name: 'SS',
        address: '10.0.0.1',
        port: 8388,
        protocol: 'shadowsocks',
        uuid: 'pass',
        security: 'aes-256-gcm',
      );

      final vmessNode = ServerNode(
        name: 'VMess',
        address: '10.0.0.2',
        port: 443,
        protocol: 'vmess',
        uuid: 'uuid',
        alterId: '0',
        network: 'tcp',
        security: 'auto',
      );

      final trojanNode = ServerNode(
        name: 'Trojan',
        address: '10.0.0.3',
        port: 443,
        protocol: 'trojan',
        uuid: 'trojan-pass',
        network: 'tcp',
      );

      final ssConfig = ssNode.toV2rayConfig();
      final vmessConfig = vmessNode.toV2rayConfig();
      final trojanConfig = trojanNode.toV2rayConfig();

      expect(ssConfig['protocol'], 'shadowsocks');
      expect(vmessConfig['protocol'], 'vmess');
      expect(trojanConfig['protocol'], 'trojan');

      // Shadowsocks uses 'servers' with 'password'+'method'
      expect(ssConfig['settings'], contains('servers'));
      expect(ssConfig['settings']['servers'][0], contains('method'));
      expect(ssConfig['settings']['servers'][0], contains('password'));

      // VMess uses 'vnext' with 'users'
      expect(vmessConfig['settings'], contains('vnext'));

      // Trojan uses 'servers' with 'password' but no 'method'
      expect(trojanConfig['settings'], contains('servers'));
      expect(trojanConfig['settings']['servers'][0], contains('password'));
      expect(
        trojanConfig['settings']['servers'][0].containsKey('method'),
        isFalse,
      );
    });
  });

  group('Shadowsocks - Encryption Cipher Coverage', () {
    final supportedCiphers = [
      'aes-128-gcm',
      'aes-256-gcm',
      'chacha20-ietf-poly1305',
    ];

    for (final cipher in supportedCiphers) {
      test('supports $cipher through full config pipeline', () {
        final clashConfig = <String, dynamic>{
          'type': 'ss',
          'name': 'SS $cipher',
          'server': '10.0.0.1',
          'port': 8388,
          'cipher': cipher,
          'password': 'test-pass',
        };

        final node = ServerNode.fromClashConfig(clashConfig);
        expect(node.security, cipher);

        final v2ray = node.toV2rayConfig();
        final servers = v2ray['settings']['servers'] as List;
        expect(servers[0]['method'], cipher);
      });
    }
  });

  group('Shadowsocks - ServerNode Properties', () {
    test('toString returns expected format', () {
      final node = ServerNode(
        name: 'SS Test',
        address: '10.0.0.1',
        port: 8388,
        protocol: 'shadowsocks',
      );

      expect(node.toString(), 'SS Test (10.0.0.1:8388)');
    });

    test('isSelected defaults to false', () {
      final node = ServerNode(
        name: 'SS',
        address: '10.0.0.1',
        port: 8388,
        protocol: 'shadowsocks',
      );

      expect(node.isSelected, isFalse);
    });

    test('latency starts as null', () {
      final node = ServerNode(
        name: 'SS',
        address: '10.0.0.1',
        port: 8388,
        protocol: 'shadowsocks',
      );

      expect(node.latency, isNull);
    });
  });
}
