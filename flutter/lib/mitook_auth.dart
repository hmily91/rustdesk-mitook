import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import 'models/platform_model.dart';

/// mitook 首次启动授权门禁。
///
/// 流程：
///   1. 本地有会话令牌 -> 向 mitook 校验；校验通过直接放行，服务端不可达时
///      对已授权设备做离线宽容（避免服务故障把所有人锁在门外）。
///   2. 无会话令牌 -> 携带软件标识 + 设备 UUID + 本机 IP 请求授权挑战。
///   3. 界面强制输入管理员在 mitook 后台生成的 4 位数字，校验通过才放行。
class MitookAuth {
  // 授权服务地址以 XOR 字节数组存放，避免明文出现在 Dart AOT 快照中。
  static const int _xor = 0xA7;
  static const List<int> _encBase = [
    0xCF, 0xD3, 0xD3, 0xD7, 0xD4, 0x9D, 0x88, 0x88, 0xCA, 0xCE, 0xD3,
    0xC8, 0xC8, 0xCC, 0x89, 0xD3, 0xD1, 0x91, 0x89, 0xD3, 0xC8, 0xD7,
  ];
  static const String _override = String.fromEnvironment('MITOOK_API_BASE');
  static String get baseUrl => _override.isNotEmpty
      ? _override
      : String.fromCharCodes(_encBase.map((b) => b ^ _xor));
  static const String software = 'rustdesk';
  static const String _sessionKey = 'mitook-session-token';
  static const Duration _timeout = Duration(seconds: 12);

  static Uri _uri(String path) => Uri.parse('$baseUrl$path');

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
    if (resp.statusCode >= 400) {
      String msg = 'HTTP ${resp.statusCode}';
      try {
        final d = jsonDecode(resp.body);
        if (d is Map && d['detail'] != null) msg = d['detail'].toString();
      } catch (_) {}
      throw Exception(msg);
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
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

    final token = await bind.mainGetOption(key: _sessionKey);
    if (token.trim().isNotEmpty) {
      try {
        final res = await _post('/api/v1/auth/validate', {
          'software': software,
          'device_id': uuid,
          'session_token': token.trim(),
        });
        if (res['valid'] == true) return const MitookResult.authorized();
      } catch (_) {
        // 已授权设备在网络/服务暂时不可用时继续放行。
        return const MitookResult.authorized();
      }
    }

    // 首次启动（或授权被删除）：请求挑战。
    try {
      final ip = await _localIp();
      final res = await _post('/api/v1/auth/challenge', {
        'software': software,
        'device_id': uuid,
        'device_name': Platform.resolvedExecutable
            .split(Platform.pathSeparator)
            .last,
        'local_ip': ip,
        'version': 'mitook-1.0',
      });
      if (res['status'] == 'authorized') {
        await bind.mainSetOption(
            key: _sessionKey, value: (res['session_token'] ?? '').toString());
        return const MitookResult.authorized();
      }
      return MitookResult.pending(
        (res['challenge_token'] ?? '').toString(),
        uuid,
        ip,
      );
    } catch (e) {
      return MitookResult.error('无法连接 mitook 授权服务（$baseUrl）：$e');
    }
  }

  static Future<MitookResult> submit(String challengeToken, String code) async {
    if (code.length != 4 || !RegExp(r'^\d{4}$').hasMatch(code)) {
      return MitookResult.error('请输入 4 位数字授权码。');
    }
    try {
      final res = await _post('/api/v1/auth/verify', {
        'challenge_token': challengeToken,
        'code': code,
      });
      final st = (res['session_token'] ?? '').toString();
      if (st.isEmpty) return MitookResult.error('服务端未返回会话令牌。');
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
  final String challengeToken;
  final String deviceId;
  final String localIp;
  final String message;

  const MitookResult._(
    this.status,
    this.challengeToken,
    this.deviceId,
    this.localIp,
    this.message,
  );

  const MitookResult.authorized()
      : this._(MitookStatus.authorized, '', '', '', '');

  const MitookResult.pending(String token, String deviceId, String ip)
      : this._(MitookStatus.pending, token, deviceId, ip, '');

  const MitookResult.error(String message)
      : this._(MitookStatus.error, '', '', '', message);
}

/// 用该组件包住应用根组件，未授权时显示不可绕过的全屏门禁。
class MitookGate extends StatefulWidget {
  final Widget child;
  const MitookGate({super.key, required this.child});

  @override
  State<MitookGate> createState() => _MitookGateState();
}

class _MitookGateState extends State<MitookGate> {
  MitookResult _result = const MitookResult.pending('', '', '');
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
    final r = await MitookAuth.submit(_result.challengeToken, _code.text.trim());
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
                      '本设备尚未获得使用授权。请联系管理员在 mitook 管理界面生成 4 位授权码后输入。',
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
                        child: const Text('重新获取授权请求'),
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
