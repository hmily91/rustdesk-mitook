import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import 'models/platform_model.dart';

/// mitook 首次启动授权门禁。
///
/// 对接的是用户自建 mitook License Server 的公开客户端接口：
///   1. 已授权设备：用本地保存的 access_token 调 /api/v1/auth/heartbeat。
///   2. 首次启动：管理员在 mitook 后台生成 4 位授权码，客户端调
///      /api/v1/auth/verify 激活并拿到 access_token。
///
/// 签名规则：按参数名升序拼 k1=v1&k2=v2，末尾追加 &key=app_secret，
/// 整体做 MD5 并转 32 位大写十六进制。
class MitookAuth {
  static const int _xor = 0xA7;

  // https://mi.tv6.top:2087
  static const List<int> _encBase = [
    0xCF, 0xD3, 0xD3, 0xD7, 0xD4, 0x9D, 0x88, 0x88, 0xCA, 0xCE, 0x89,
    0xD3, 0xD1, 0x91, 0x89, 0xD3, 0xC8, 0xD7, 0x9D, 0x95, 0x97, 0x9F,
    0x90,
  ];
  // app_cc1afd7b7600aaf1
  static const List<int> _encAppId = [
    0xC6, 0xD7, 0xD7, 0xF8, 0xC4, 0xC4, 0x96, 0xC6, 0xC1, 0xC3, 0x90,
    0xC5, 0x90, 0x91, 0x97, 0x97, 0xC6, 0xC6, 0xC1, 0x96,
  ];
  // mitook 后台「rust」软件的应用密钥
  static const List<int> _encSecret = [
    0xC6, 0x97, 0x96, 0x9E, 0xC6, 0x91, 0x94, 0x91, 0x95, 0x93, 0x92,
    0x97, 0xC1, 0x94, 0x91, 0x96, 0x96, 0x90, 0xC2, 0xC4, 0x90, 0x94,
    0x93, 0xC5, 0x96, 0x9F, 0xC1, 0x90, 0x9E, 0x95, 0x90, 0x92, 0x96,
    0x96, 0x94, 0x9F, 0x93, 0x93, 0xC3, 0xC6, 0x96, 0x94, 0x95, 0x93,
    0x94, 0xC1, 0x97, 0x92,
  ];

  static const String _override = String.fromEnvironment('MITOOK_API_BASE');
  static String get baseUrl => _override.isNotEmpty
      ? _override
      : String.fromCharCodes(_encBase.map((b) => b ^ _xor));
  static String get appId => String.fromCharCodes(_encAppId.map((b) => b ^ _xor));
  static String get appSecret =>
      String.fromCharCodes(_encSecret.map((b) => b ^ _xor));

  static const String _sessionKey = 'mitook-session-token';
  static const Duration _timeout = Duration(seconds: 12);

  static Uri _uri(String path) => Uri.parse('$baseUrl$path');

  static String _sign(Map<String, Object> params) {
    final keys = params.keys.toList()..sort();
    final parts = <String>[];
    for (final k in keys) {
      final v = params[k].toString();
      if (v.isEmpty) continue;
      parts.add('$k=$v');
    }
    parts.add('key=$appSecret');
    return md5.convert(utf8.encode(parts.join('&'))).toString().toUpperCase();
  }

  static int _ts() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  static Future<String> _localIp() async {
    try {
      final ifaces = await NetworkInterface.list(
          type: InternetAddressType.IPv4, includeLoopback: false);
      for (final i in ifaces) {
        for (final a in i.addresses) {
          if (!a.isLoopback && !a.address.startsWith('169.254')) {
            return a.address;
          }
        }
      }
    } catch (_) {}
    return '';
  }

  static Future<Map<String, dynamic>> _post(
      String path, Map<String, dynamic> body) async {
    final resp = await http
        .post(_uri(path),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode(body))
        .timeout(_timeout);
    Map<String, dynamic> data;
    try {
      data = jsonDecode(resp.body) as Map<String, dynamic>;
    } catch (_) {
      throw Exception('服务返回异常（HTTP ${resp.statusCode}）');
    }
    if (resp.statusCode >= 400) {
      throw Exception((data['message'] ?? 'HTTP ${resp.statusCode}').toString());
    }
    if (data['code'] != 0) {
      final detail = data['data'];
      String extra = '';
      if (detail is Map && detail['status_text'] != null) {
        extra = "（${detail['status_text']}）";
      }
      final msg = data['message'] ?? '请求失败';
      throw Exception('$msg$extra');
    }
    final d = data['data'];
    return d is Map<String, dynamic> ? d : <String, dynamic>{};
  }

  static Future<MitookResult> check() async {
    String uuid;
    try {
      uuid = await bind.mainGetUuid();
    } catch (_) {
      uuid = '';
    }
    if (uuid.isEmpty) {
      return MitookResult.error('无法读取设备标识，请稍后重试。');
    }

    final token = (await bind.mainGetOption(key: _sessionKey)).trim();
    if (token.isNotEmpty) {
      try {
        final ts = _ts();
        final res = await _post('/api/v1/auth/heartbeat', {
          'access_token': token,
          'timestamp': ts,
          'sign': _sign({'access_token': token, 'timestamp': ts}),
        });
        if (res['status'] == 'normal') return const MitookResult.authorized();
      } catch (_) {
        // 服务暂时不可达时，已持有令牌的设备继续放行，避免把人锁在门外。
        return const MitookResult.authorized();
      }
      // 令牌已失效/过期/被撤销：清掉本地令牌，重新走授权码流程。
      await bind.mainSetOption(key: _sessionKey, value: '');
    }

    final ip = await _localIp();
    return MitookResult.pending(uuid, ip);
  }

  static Future<MitookResult> submit(String code) async {
    final cleaned = code.trim();
    if (cleaned.length != 4 || !RegExp(r'^\d{4}$').hasMatch(cleaned)) {
      return MitookResult.error('请输入 4 位数字授权码。');
    }
    try {
      final ts = _ts();
      final res = await _post('/api/v1/auth/verify', {
        'app_id': appId,
        'auth_code': cleaned,
        'timestamp': ts,
        'sign': _sign({
          'app_id': appId,
          'auth_code': cleaned,
          'timestamp': ts,
        }),
      });
      final st = (res['access_token'] ?? '').toString();
      if (st.isEmpty) return MitookResult.error('服务端未返回访问令牌。');
      await bind.mainSetOption(key: _sessionKey, value: st);
      return const MitookResult.authorized();
    } catch (e) {
      return MitookResult.error(e.toString().replaceAll('Exception: ', ''));
    }
  }
}

enum MitookStatus { authorized, pending, error }

class MitookResult {
  final MitookStatus status;
  final String deviceId;
  final String localIp;
  final String message;

  const MitookResult._(this.status, this.deviceId, this.localIp, this.message);

  const MitookResult.authorized()
      : this._(MitookStatus.authorized, '', '', '');

  const MitookResult.pending(String deviceId, String ip)
      : this._(MitookStatus.pending, deviceId, ip, '');

  const MitookResult.error(String message)
      : this._(MitookStatus.error, '', '', message);
}

/// 用该组件包住应用根组件，未授权时显示不可绕过的全屏门禁。
class MitookGate extends StatefulWidget {
  final Widget child;
  const MitookGate({super.key, required this.child});

  @override
  State<MitookGate> createState() => _MitookGateState();
}

class _MitookGateState extends State<MitookGate> {
  MitookResult _result = const MitookResult.pending('', '');
  bool _checking = true;
  bool _submitting = false;
  final TextEditingController _code = TextEditingController();

  @override
  void initState() {
    super.initState();
    _check();
  }

  Future<void> _check() async {
    setState(() => _checking = true);
    final r = await MitookAuth.check();
    if (!mounted) return;
    setState(() {
      _result = r;
      _checking = false;
      _code.clear();
    });
  }

  Future<void> _submit() async {
    setState(() => _submitting = true);
    final r = await MitookAuth.submit(_code.text.trim());
    if (!mounted) return;
    setState(() {
      _submitting = false;
      _result = r;
      _code.clear();
    });
  }

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_result.status == MitookStatus.authorized) return widget.child;
    final content = _checking
        ? const Center(child: CircularProgressIndicator())
        : _GateScreen(
            result: _result,
            controller: _code,
            submitting: _submitting,
            onSubmit: _submit,
            onRetry: _check,
          );
    return Directionality(
      textDirection: TextDirection.ltr,
      child: Material(color: const Color(0xFFF4F6FA), child: content),
    );
  }
}

class _GateScreen extends StatelessWidget {
  final MitookResult result;
  final TextEditingController controller;
  final bool submitting;
  final VoidCallback onSubmit;
  final VoidCallback onRetry;

  const _GateScreen({
    required this.result,
    required this.controller,
    required this.submitting,
    required this.onSubmit,
    required this.onRetry,
  });

  @override
  Widget build(BuildContext context) {
    final isError = result.status == MitookStatus.error;
    return Scaffold(
      backgroundColor: const Color(0xFFF4F6FA),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: Card(
              elevation: 4,
              shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16)),
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Icon(Icons.lock_outline,
                        size: 48, color: Color(0xFF2F6BFF)),
                    const SizedBox(height: 14),
                    const Text(
                      '首次启动授权',
                      textAlign: TextAlign.center,
                      style:
                          TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
                    ),
                    const SizedBox(height: 8),
                    const Text(
                      '本设备尚未获得使用授权。请联系管理员在 mitook 后台生成 4 位授权码后输入。',
                      textAlign: TextAlign.center,
                      style: TextStyle(fontSize: 13, color: Colors.black54),
                    ),
                    const SizedBox(height: 20),
                    if (isError) ...[
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: const Color(0xFFFEF2F2),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Text(result.message,
                            style: const TextStyle(
                                color: Color(0xFFB91C1C), fontSize: 13)),
                      ),
                      const SizedBox(height: 16),
                      SizedBox(
                        width: double.infinity,
                        child: ElevatedButton(
                          onPressed: onRetry,
                          child: const Text('重试'),
                        ),
                      ),
                    ] else ...[
                      _InfoRow(label: '设备 ID', value: result.deviceId),
                      _InfoRow(
                          label: '本地 IP',
                          value: result.localIp.isEmpty ? '未知' : result.localIp),
                      _InfoRow(label: '授权服务', value: MitookAuth.baseUrl),
                      const SizedBox(height: 18),
                      TextField(
                        controller: controller,
                        keyboardType: TextInputType.number,
                        maxLength: 4,
                        textAlign: TextAlign.center,
                        inputFormatters: [
                          FilteringTextInputFormatter.digitsOnly,
                        ],
                        style: const TextStyle(
                          fontSize: 30,
                          fontWeight: FontWeight.bold,
                          letterSpacing: 10,
                        ),
                        decoration: const InputDecoration(
                          hintText: '····',
                          counterText: '',
                          border: OutlineInputBorder(),
                        ),
                        onSubmitted: (_) {
                          if (!submitting) onSubmit();
                        },
                      ),
                      const SizedBox(height: 14),
                      SizedBox(
                        width: double.infinity,
                        height: 46,
                        child: ElevatedButton(
                          onPressed: submitting ? null : onSubmit,
                          child: submitting
                              ? const SizedBox(
                                  height: 18,
                                  width: 18,
                                  child: CircularProgressIndicator(
                                      strokeWidth: 2))
                              : const Text('验证并进入'),
                        ),
                      ),
                      const SizedBox(height: 10),
                      TextButton(
                        onPressed: onRetry,
                        child: const Text('重新检测授权状态'),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _InfoRow extends StatelessWidget {
  final String label;
  final String value;
  const _InfoRow({required this.label, required this.value});

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        children: [
          SizedBox(width: 72, child: Text(label, style: const TextStyle(
              fontSize: 12, color: Colors.black54))),
          Expanded(
            child: Text(
              value,
              style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ],
      ),
    );
  }
}
