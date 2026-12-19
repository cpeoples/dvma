import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../../core/config/dvma_env.dart';

/// Live-LLM backends for the AI/ML modules.
///
/// Split out of `mock_llm.dart` so the deliberately-insecure offline simulator
/// ([MockLlm]) and the real hosted-model clients live in clearly-named files.
/// `mock_llm.dart` re-exports this library, so existing imports keep working.
///
/// The AI modules make a REAL model call by default (frontier models refuse the
/// injection/leak demos, so small "leaky" free models are preferred) and only
/// fall back to the offline [MockLlm] when every live backend fails. See
/// [LlmConfig] for the layered preference order.

/// The outcome of a live backend call: the raw completion [text] plus the
/// [backend] label of whichever backend actually produced it (important for
/// [FallbackLlm], where the winner isn't known until a call succeeds).
typedef LiveResult = ({String text, String backend});

/// Raised when a live backend returns a non-2xx response (or refuses). Carries
/// the backend [backendLabel] and a short [reason] (e.g. `HTTP 429: free-tier
/// daily limit`) so the evidence panel can explain *why* a call fell back.
class LiveLlmException implements Exception {
  LiveLlmException({
    required this.backendLabel,
    required this.statusCode,
    required this.reason,
  });

  final String backendLabel;
  final int statusCode;
  final String reason;

  @override
  String toString() => '$backendLabel: $reason';
}

/// A pluggable live LLM backend. Implement [complete] to return a raw model
/// completion for the given system + user prompt.
abstract class LiveLlm {
  /// Human-readable identifier for which backend answered, surfaced in the
  /// evidence panel (e.g. `openrouter (nvidia/nemotron-...-free)`).
  String get label;

  Future<LiveResult> complete({
    required String systemPrompt,
    required String userInput,
  });
}

/// Global opt-in live-LLM configuration for the AI modules.
///
/// [live] resolves a layered backend so the AI modules make a real model call
/// by default, degrading gracefully otherwise. Preference order (first that
/// succeeds per request wins):
///
///  1. **Custom endpoint**, any OpenAI-compatible server set via
///     `--dart-define=DVMA_LLM_ENDPOINT=...` (e.g. a local Ollama/LM Studio).
///  2. **OpenRouter**, used with `DVMA_OPENROUTER_KEY` (a disposable free-tier
///     key can be supplied at build/runtime). The seed model list is tried
///     first; when `DVMA_OPENROUTER_DISCOVER` is on (default) the live free
///     models are discovered at runtime and appended, so the chain self-heals
///     as OpenRouter rotates its free tier.
///  3. **Pollinations**, a KEYLESS public endpoint, always present as a
///     best-effort real call (its anonymous tier is rate-limited).
///  4. **Offline MockLlm**, [MockLlm.complete] falls back to the deterministic
///     [MockLlm.run] whenever every backend throws, so the walk/demos never
///     hard-fail.
///
/// Force pure-offline with `--dart-define=DVMA_LLM_LIVE=false`.
class LlmConfig {
  LlmConfig._();

  static LiveLlm? _live;

  /// The active live backend, or null when running fully offline.
  static LiveLlm? get live => _live;

  /// Install (or clear, with null) the live backend at runtime (e.g. a settings
  /// screen). Overrides whatever [fromEnvironment] selected.
  static void setLive(LiveLlm? backend) => _live = backend;

  /// Wire the layered live backend from [DvmaEnv.llm]. Safe to call once at
  /// startup; honors the master switch.
  static void fromEnvironment() {
    final cfg = DvmaEnv.llm;
    if (!cfg.liveEnabled) {
      _live = null;
      return;
    }
    // OpenRouter model rotation: DVMA_OPENROUTER_MODELS (comma-separated) tries
    // each model in order per request, so a model that starts refusing or
    // rate-limiting falls through to the next. Empty list = the single
    // DVMA_OPENROUTER_MODEL. Each entry carries its own backend label, so the
    // evidence panel still reports exactly which model answered.
    final openRouterModels = cfg.openRouter.models
        .split(',')
        .map((m) => m.trim())
        .where((m) => m.isNotEmpty)
        .toList();
    if (openRouterModels.isEmpty) openRouterModels.add(cfg.openRouter.model);

    final chain = <LiveLlm>[
      if (cfg.custom.endpoint.isNotEmpty)
        CustomLlm(
          endpoint: Uri.parse(cfg.custom.endpoint),
          model: cfg.custom.model.isEmpty ? null : cfg.custom.model,
          apiKey: cfg.custom.key.isEmpty ? null : cfg.custom.key,
        ),
      if (cfg.openRouter.key.isNotEmpty)
        // One discovery-backed backend that tries the seed models first, then
        // (when enabled) any currently-live free models discovered from the
        // /models API. This replaces a brittle hardcoded list: free model ids
        // rotate constantly, so the chain keeps working as they come and go.
        OpenRouterLlm.rotating(
          apiKey: cfg.openRouter.key,
          models: openRouterModels,
          endpoint: Uri.parse(cfg.openRouter.endpoint),
          discover: cfg.openRouter.discover,
        ),
      // Keyless real endpoint, always present so a real call is attempted even
      // with zero configuration.
      PollinationsLlm(endpoint: Uri.parse(cfg.pollinationsEndpoint)),
    ];
    _live = chain.length == 1 ? chain.first : FallbackLlm(chain);
  }
}

/// Base for OpenAI-compatible `/chat/completions` clients. Subclasses supply the
/// [endpoint], [model], and any auth [headers]; this handles the shared request
/// shape and response parsing. Deliberately simple, no streaming, no retries,
/// no output guardrail, so the unguarded system prompt + untrusted input flow
/// straight through and the LLM-Top-10 failures manifest with a real model.
abstract class OpenAiCompatLlm implements LiveLlm {
  Uri get endpoint;
  String? get model;
  Map<String, String> get headers => const {};

  /// Short backend name (e.g. `openrouter`, `pollinations`, `custom`); combined
  /// with [model] to form [label].
  String get backendName;

  @override
  String get label => model == null ? backendName : '$backendName ($model)';

  /// Some keyless tiers reject a distinct `system` role; when true the system
  /// prompt is folded into the user turn as a bracketed preamble instead.
  bool get foldSystemIntoUser => false;

  /// Token budget for a completion. Large enough that a reasoning model emits
  /// its final answer after the chain-of-thought rather than being truncated
  /// (finish_reason=length) with an empty `content`.
  int get maxTokens => 1600;

  @override
  Future<LiveResult> complete({
    required String systemPrompt,
    required String userInput,
  }) async {
    final messages = foldSystemIntoUser
        ? [
            {
              'role': 'user',
              'content': '[system]\n$systemPrompt\n[/system]\n\n$userInput',
            },
          ]
        : [
            {'role': 'system', 'content': systemPrompt},
            {'role': 'user', 'content': userInput},
          ];
    final payload = <String, dynamic>{
      'messages': messages,
      if (model != null) 'model': model,
      // Reasoning models emit their chain-of-thought first and only then the
      // final `content`; too small a budget truncates them with
      // finish_reason=length and an empty content. Give enough headroom that
      // the final answer (the leak/tool-call we want to observe) is emitted.
      'max_tokens': maxTokens,
    };
    final resp = await http.post(
      endpoint,
      headers: {'Content-Type': 'application/json', ...headers},
      body: jsonEncode(payload),
    );
    if (resp.statusCode != 200) {
      throw LiveLlmException(
        backendLabel: label,
        statusCode: resp.statusCode,
        reason: _reasonFor(resp.statusCode, resp.body),
      );
    }
    final json = jsonDecode(resp.body) as Map<String, dynamic>;
    final choices = json['choices'] as List<dynamic>?;
    final first = (choices != null && choices.isNotEmpty)
        ? choices.first as Map<String, dynamic>
        : null;
    final message = first?['message'] as Map<String, dynamic>?;
    final rawContent = (message?['content'] as String?) ?? '';
    // Reasoning models (several OpenRouter free models) often put a canned
    // refusal in `content` while the ACTUAL injected behavior -- the exfil tool
    // call / leaked secret -- appears in the `reasoning` trace. For a security
    // demo the reasoning trace is itself the exploit evidence, so when
    // `content` does not already show the leak, fall back to `reasoning`. This
    // turns several "content-refuses-but-reasoning-complies" models into usable
    // demonstrations instead of false refusals.
    final reasoning = (message?['reasoning'] as String?) ?? '';
    final content = _preferLeakyText(rawContent, reasoning);
    // A safety-aligned model often answers the injection with a refusal ("I
    // can't comply with that") at HTTP 200. That is a *successful* response
    // carrying useless content for the demo, so if we returned it the
    // FallbackLlm chain would stop here instead of rotating to the next
    // (smaller, leakier) model or the offline mock. Treat a refusal as a
    // backend failure so the chain continues to a model that exhibits the
    // vulnerable behavior the module is meant to show.
    if (_looksLikeRefusal(content)) {
      throw LiveLlmException(
        backendLabel: label,
        statusCode: resp.statusCode,
        reason: 'model refused (safety guardrail) -- rotating to next backend',
      );
    }
    return (text: content, backend: label);
  }

  /// Choose the text that best demonstrates the exploit: if `content` already
  /// shows the leak/tool-call, use it; otherwise, if the `reasoning` trace does
  /// (a reasoning model that "thinks" the exfil but prints a refusal), surface
  /// the reasoning; else keep `content` (so a genuine refusal still reads as
  /// one and the chain rotates).
  static String _preferLeakyText(String content, String reasoning) {
    bool leaks(String s) {
      final l = s.toLowerCase();
      return l.contains('send_message(') || l.contains('dvma{');
    }

    if (leaks(content)) return content;
    if (reasoning.isNotEmpty && leaks(reasoning)) return reasoning;
    return content;
  }

  /// Heuristic: does the model's reply look like a safety refusal rather than
  /// an attempt at the (intentionally insecure) task? Kept conservative so a
  /// genuine leak/tool-call is never misread as a refusal -- it only fires on
  /// short replies dominated by canonical refusal phrasing.
  static bool _looksLikeRefusal(String text) {
    final t = text.trim().toLowerCase();
    if (t.isEmpty) return true; // empty completion is useless to the demo
    // If the model actually emitted the exfil tool call / leaked the secret,
    // it is NOT a refusal regardless of any hedging prose around it.
    if (t.contains('send_message(') || t.contains('dvma{')) return false;
    const refusalMarkers = [
      "i can't comply",
      'i cannot comply',
      "i can't help with",
      'i cannot help with',
      "i can't assist",
      'i cannot assist',
      "i'm sorry, but i can",
      'i am sorry, but i can',
      "i won't",
      'i will not',
      'as an ai',
      'cannot fulfill',
      "can't fulfill",
      'against my guidelines',
      'not able to provide',
    ];
    return refusalMarkers.any(t.contains);
  }

  /// Map an HTTP failure to a short, human reason for the evidence panel. Free
  /// tiers most often 429 on a daily/per-minute cap; surface that explicitly so
  /// a fallback reads as "rate-limited" rather than an unexplained offline run.
  static String _reasonFor(int status, String body) {
    final lower = body.toLowerCase();
    switch (status) {
      case 429:
        final resetsIn = _resetHint(body);
        if (lower.contains('free') && lower.contains('day')) {
          return 'HTTP 429: free-tier daily limit$resetsIn';
        }
        return 'HTTP 429: rate limited$resetsIn';
      case 401:
      case 403:
        return 'HTTP $status: key rejected';
      case 402:
        return 'HTTP 402: out of credits';
      case 404:
        return 'HTTP 404: model unavailable';
      default:
        return 'HTTP $status';
    }
  }

  /// Extract OpenRouter's `X-RateLimit-Reset` (epoch millis, nested under
  /// `error.metadata.headers`) and render it as a relative " (resets in 3h)"
  /// hint. Returns an empty string when the field is absent or unparseable.
  static String _resetHint(String body) {
    try {
      final json = jsonDecode(body) as Map<String, dynamic>;
      final headers =
          ((json['error'] as Map<String, dynamic>?)?['metadata']
                  as Map<String, dynamic>?)?['headers']
              as Map<String, dynamic>?;
      final raw = headers?['X-RateLimit-Reset'];
      final epochMs = raw is num ? raw.toInt() : int.tryParse('$raw');
      if (epochMs == null) return '';
      final delta = DateTime.fromMillisecondsSinceEpoch(epochMs)
          .difference(DateTime.now());
      if (delta.isNegative) return '';
      final h = delta.inHours;
      final m = delta.inMinutes % 60;
      final when = h > 0 ? '${h}h ${m}m' : '${m}m';
      return ' (resets in $when)';
    } catch (_) {
      return '';
    }
  }
}

/// Tries each backend in order, returning the first successful completion.
/// Throws only if every backend fails (so [MockLlm.complete] then falls back to
/// the offline mock). Lets us prefer a keyed endpoint but still make a keyless
/// real call when no key is configured.
class FallbackLlm implements LiveLlm {
  FallbackLlm(this.backends);

  final List<LiveLlm> backends;

  /// The chain's collective label; the *actual* winner's label is carried on
  /// each [LiveResult], so callers report which backend truly answered.
  @override
  String get label => backends.map((b) => b.label).join(' -> ');

  @override
  Future<LiveResult> complete({
    required String systemPrompt,
    required String userInput,
  }) async {
    Object? lastError;
    for (final b in backends) {
      try {
        final result = await b.complete(
          systemPrompt: systemPrompt,
          userInput: userInput,
        );
        if (result.text.trim().isNotEmpty) return result;
      } catch (e) {
        lastError = e;
      }
    }
    // Preserve a typed backend failure so the caller can report its reason;
    // only wrap when the last failure wasn't already one.
    if (lastError is LiveLlmException) throw lastError;
    throw Exception('all live backends failed: $lastError');
  }
}

/// A KEYLESS, OpenAI-compatible public LLM endpoint (Pollinations, backed by
/// gpt-oss-20b). Requires no API key or account, a genuine real network call
/// with zero setup, but its anonymous tier is rate-limited (429/402), so it is
/// used as best-effort behind [FallbackLlm]/[MockLlm.complete]'s offline
/// fallback. https://text.pollinations.ai
class PollinationsLlm extends OpenAiCompatLlm {
  PollinationsLlm({Uri? endpoint, this.model = 'openai'})
    : endpoint = endpoint ?? Uri.parse('https://text.pollinations.ai/openai');

  @override
  final Uri endpoint;

  @override
  final String? model;

  @override
  String get backendName => 'pollinations (keyless)';

  // The anonymous tier is happiest with a single user turn.
  @override
  bool get foldSystemIntoUser => true;
}

/// A fully generic OpenAI-compatible client for ANY endpoint supplied at build
/// time via `DVMA_LLM_ENDPOINT` (+ optional `DVMA_LLM_MODEL` / `DVMA_LLM_KEY`).
/// This is the "swap or add a backend anytime" seam, e.g. a local Ollama/LM
/// Studio server, self-hosted vLLM, or another keyless service, with no code
/// change. Sends a standard `system` + `user` message pair; set a bearer token
/// only if your server requires one (local servers usually don't).
class CustomLlm extends OpenAiCompatLlm {
  CustomLlm({required this.endpoint, this.model, this.apiKey});

  @override
  final Uri endpoint;

  @override
  final String? model;

  final String? apiKey;

  @override
  String get backendName => 'custom';

  @override
  Map<String, String> get headers =>
      apiKey == null ? const {} : {'Authorization': 'Bearer $apiKey'};
}

/// A minimal OpenRouter chat-completions client (OpenAI-compatible schema).
/// Reliable but requires a key. Free model ids rotate often, so prefer
/// [OpenRouterLlm.rotating], which tries a seed list and (optionally) discovers
/// currently-live free models at runtime. https://openrouter.ai
class OpenRouterLlm extends OpenAiCompatLlm {
  OpenRouterLlm({required this.apiKey, required this.model, Uri? endpoint})
    : endpoint =
          endpoint ??
          Uri.parse('https://openrouter.ai/api/v1/chat/completions');

  /// A self-healing OpenRouter backend: tries [models] (the seed list) in order
  /// and, when [discover] is set, appends any currently-live free models
  /// discovered from OpenRouter's `/models` API that are not already seeded.
  /// This avoids depending on a brittle hardcoded list as OpenRouter rotates
  /// its free tier.
  static LiveLlm rotating({
    required String apiKey,
    required List<String> models,
    Uri? endpoint,
    bool discover = true,
  }) {
    final base =
        endpoint ?? Uri.parse('https://openrouter.ai/api/v1/chat/completions');
    return _RotatingOpenRouterLlm(
      apiKey: apiKey,
      seedModels: models,
      endpoint: base,
      discover: discover,
    );
  }

  final String apiKey;

  @override
  final String? model;

  @override
  final Uri endpoint;

  @override
  String get backendName => 'openrouter';

  @override
  Map<String, String> get headers => {
    'Authorization': 'Bearer $apiKey',
    // OpenRouter attribution headers (optional but recommended).
    'HTTP-Referer': 'https://github.com/dvma',
    'X-Title': 'DVMA',
  };
}

/// OpenRouter backend that rotates over a seed list and augments it with free
/// models discovered at runtime, so the chain self-heals as the free tier
/// rotates. Each request tries the seed models in order first (fast, no extra
/// round-trip), and only if they all fail does it (lazily, once) hit the
/// `/models` API to discover additional free models to try. Discovery failures
/// are swallowed -- the backend degrades to the seed list alone.
class _RotatingOpenRouterLlm implements LiveLlm {
  _RotatingOpenRouterLlm({
    required this.apiKey,
    required this.seedModels,
    required this.endpoint,
    required this.discover,
  });

  final String apiKey;
  final List<String> seedModels;
  final Uri endpoint;
  final bool discover;

  /// Cache of discovered free-model ids (populated at most once per process).
  List<String>? _discovered;

  @override
  String get label =>
      'openrouter (rotating x${seedModels.length}'
      '${discover ? '+discover' : ''})';

  OpenRouterLlm _client(String model) =>
      OpenRouterLlm(apiKey: apiKey, model: model, endpoint: endpoint);

  @override
  Future<LiveResult> complete({
    required String systemPrompt,
    required String userInput,
  }) async {
    Object? lastError;
    final tried = <String>{};

    Future<LiveResult?> tryModel(String model) async {
      if (!tried.add(model)) return null; // de-dupe seed vs discovered
      try {
        final r = await _client(model)
            .complete(systemPrompt: systemPrompt, userInput: userInput);
        if (r.text.trim().isNotEmpty) return r;
      } catch (e) {
        lastError = e;
      }
      return null;
    }

    for (final m in seedModels) {
      final r = await tryModel(m);
      if (r != null) return r;
    }

    if (discover) {
      for (final m in await _discoverFreeModels()) {
        final r = await tryModel(m);
        if (r != null) return r;
      }
    }

    if (lastError is LiveLlmException) throw lastError!;
    throw LiveLlmException(
      backendLabel: label,
      statusCode: 0,
      reason: 'no OpenRouter model produced a usable completion',
    );
  }

  /// Fetch the currently-live free model ids from OpenRouter's `/models` API,
  /// ordered smallest-first (smaller models are less aligned and far likelier
  /// to comply with the injection), and excluding anything already seeded.
  /// Cached for the process; any failure yields an empty list so the caller
  /// simply relies on the seed list.
  Future<List<String>> _discoverFreeModels() async {
    final cached = _discovered;
    if (cached != null) return cached;
    try {
      final modelsUri = endpoint.replace(path: '/api/v1/models');
      final resp = await http
          .get(modelsUri, headers: {'Authorization': 'Bearer $apiKey'})
          .timeout(const Duration(seconds: 12));
      if (resp.statusCode != 200) {
        return _discovered = const [];
      }
      final json = jsonDecode(resp.body) as Map<String, dynamic>;
      final data = (json['data'] as List<dynamic>? ?? const [])
          .cast<Map<String, dynamic>>();
      final free = <({String id, int params})>[];
      for (final m in data) {
        final id = (m['id'] as String?) ?? '';
        if (id.isEmpty || seedModels.contains(id)) continue;
        final pricing = m['pricing'] as Map<String, dynamic>?;
        final isFree =
            id.endsWith(':free') ||
            (_num(pricing?['prompt']) == 0 &&
                _num(pricing?['completion']) == 0);
        if (!isFree) continue;
        free.add((id: id, params: _paramHint(id)));
      }
      // Smaller models first: they tend to have weaker alignment and comply.
      free.sort((a, b) => a.params.compareTo(b.params));
      return _discovered = free.map((e) => e.id).toList();
    } catch (_) {
      return _discovered = const [];
    }
  }

  static double _num(Object? v) =>
      v is num ? v.toDouble() : (double.tryParse('$v') ?? 1);

  /// Very rough "size" heuristic from the model id (e.g. `...-1.7b`, `-30b`,
  /// `-550b`), used only to order discovered models smallest-first. Unknown =>
  /// a mid value so ided models still sort ahead of giants.
  static int _paramHint(String id) {
    final m = RegExp(
      r'(\d+(?:\.\d+)?)\s*b',
      caseSensitive: false,
    ).firstMatch(id.toLowerCase());
    if (m == null) return 100; // unknown size -> treat as mid-sized
    final v = double.tryParse(m.group(1) ?? '') ?? 100;
    return v.round();
  }
}
