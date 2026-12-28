import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/platform_real_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';

/// Parcel/Bundle Type-Mismatch Deserialization DoS (Android, MobiSys 2026).
///
/// The native probe marshals a real `Bundle`
/// (holding a `String` under "items") through a real `Parcel`, then a
/// privileged reader requests "items" as a `ParcelableArrayList`. The
/// crash/no-crash outcome is the Android framework's own - there is no Dart
/// model. On a non-Android host the screen reports that this real check is
/// Android-only.
class ParcelBundleTypeMismatchDosScreen extends StatefulWidget {
  const ParcelBundleTypeMismatchDosScreen({super.key});

  static const String vulnId = 'parcel_bundle_type_mismatch_dos';

  @override
  State<ParcelBundleTypeMismatchDosScreen> createState() =>
      _ParcelBundleTypeMismatchDosScreenState();
}

class _ParcelBundleTypeMismatchDosScreenState
    extends State<ParcelBundleTypeMismatchDosScreen> {
  String? _nativeResult;

  Future<void> _run() async {
    final native = await PlatformRealBridge.parcelBundleTypeMismatch();

    await DvmaEvidence.record(
      ParcelBundleTypeMismatchDosScreen.vulnId,
      'bundle-type-mismatch',
      native ?? 'unavailable (real Parcel/Bundle check runs on Android only)',
    );

    if (!mounted) return;
    setState(() {
      _nativeResult =
          native ??
          'This is a real android.os.Parcel/Bundle check; run it on '
              'the Android device to see the framework outcome.';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: ParcelBundleTypeMismatchDosScreen.vulnId,
      title: 'Parcel/Bundle Type-Mismatch DoS',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'A component reads a typed extra from a Bundle received across IPC '
          'and trusts the declared type. An attacker crafts a Bundle whose '
          'stored value type does not match the requested type, so unparceling '
          'throws an unchecked exception. When the reader is a privileged '
          'process that eagerly deserializes attacker extras, the throw crashes '
          'it - a denial of service. This module performs the check: it '
          'marshals an android.os.Bundle through a real android.os.Parcel, then '
          'an unguarded privileged reader requests the mismatched type and hits '
          'the framework exception; the secure reader type-checks first and '
          'never throws. The result below is the framework\'s own outcome.',
      children: [
        DemoActionButton(
          label: 'Deliver mismatched Bundle (real Parcel round-trip)',
          onPressed: _run,
        ),
        if (_nativeResult != null)
          EvidencePanel(
            label: 'Parcel/Bundle outcome (native)',
            value: _nativeResult!,
          ),
      ],
    );
  }
}
