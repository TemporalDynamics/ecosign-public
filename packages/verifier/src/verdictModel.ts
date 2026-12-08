import type { EcoProofReport, ProofKind, ProofReport, ProofState } from './proofs';

export type VerdictBannerLevel = 'verified_full' | 'verified_with_caveats' | 'invalid';

export type ProofRowTone = 'green' | 'amber' | 'red' | 'blue' | 'gray';

export type ProofVerdictRow = {
  kind: ProofKind;
  label: string;
  state: ProofState;
  badgeLabel: string;
  tone: ProofRowTone;
  detail: string;
  stageWarning?: string;
  verifiedProperties: string[];
  unverifiedProperties: string[];
};

export type VerificationVerdictView = {
  banner: {
    level: VerdictBannerLevel;
    title: string;
    subtitle: string;
  };
  proofRows: ProofVerdictRow[];
  signersWarning: string | null;
  warnings: string[];
  timestampBadge: {
    label: string;
    tone: ProofRowTone;
  };
};

export type VerifiableResultInput = {
  valid: boolean;
  timestampValid?: boolean;
  originalFileMatches?: boolean | null;
  originalFileMismatchReason?: 'signed_version' | 'other_witness' | 'source_version' | 'unknown';
  warnings?: string[];
  errors?: string[];
  error?: string;
  proofReport?: EcoProofReport;
};

const PROOF_LABELS: Record<ProofKind, string> = {
  tsa: 'Sello de tiempo (TSA RFC 3161)',
  rekor: 'Registro de transparencia (Rekor)',
  polygon: 'Anclaje público (Polygon)',
  bitcoin: 'Anclaje público (Bitcoin / OTS)',
};

const STATE_BADGES: Record<ProofState, { label: string; tone: ProofRowTone }> = {
  verified: { label: 'Verificado', tone: 'green' },
  invalid: { label: 'Inválido', tone: 'red' },
  pending: { label: 'Pendiente', tone: 'blue' },
  failed: { label: 'Falló', tone: 'red' },
  not_verifiable: { label: 'No verificable localmente', tone: 'amber' },
  absent: { label: 'No incluido', tone: 'gray' },
};

export function describeProofReason(proof: ProofReport): string {
  const { kind, state, reason } = proof;

  if (state === 'verified') {
    if (kind === 'tsa') {
      return 'Huella, firma criptográfica CMS y cadena de confianza TSA verificadas localmente.';
    }
    if (kind === 'rekor') {
      return 'Compromiso del documento, prueba de inclusión Merkle (RFC 6962) y firma del log Rekor verificados localmente.';
    }
    return 'Prueba criptográfica verificada localmente.';
  }

  if (state === 'absent') {
    return 'Este certificado no incluye una prueba de este mecanismo.';
  }

  if (state === 'pending') {
    return 'Enviado y pendiente de confirmación asincrónica. No representa una alteración del documento.';
  }

  if (state === 'failed') {
    return 'El proveedor reportó un fallo; no existe evidencia confirmada de este mecanismo.';
  }

  if (state === 'invalid') {
    switch (reason) {
      case 'imprint_mismatch':
        return 'El sello TSA corresponde a un hash distinto al declarado en el certificado.';
      case 'tsa_signature_check_failed':
        return 'La firma criptográfica CMS del sello TSA falló (token alterado o corrupto).';
      case 'simulated_token_is_not_a_real_timestamp':
        return 'El token TSA es simulado y no corresponde a un sello RFC 3161 real.';
      case 'token_missing':
        return 'El certificado declara TSA confirmado pero no contiene el token.';
      case 'rekor_commitment_mismatch':
        return 'La entrada de Rekor no corresponde al hash testigo declarado en el certificado.';
      case 'rekor_inclusion_proof_root_mismatch':
      case 'rekor_inclusion_proof_invalid':
        return 'La prueba de inclusión Merkle RFC 6962 de Rekor es inválida.';
      case 'rekor_checkpoint_root_mismatch':
        return 'El checkpoint de Rekor no coincide con la raíz de la prueba de inclusión.';
      case 'rekor_set_signature_invalid':
        return 'La firma del log Rekor (SET) es inválida.';
      default:
        return `La prueba contradice el certificado (${reason ?? 'inválida'}).`;
    }
  }

  // state === 'not_verifiable'
  switch (reason) {
    case 'tsa_signature_ok_but_issuer_not_authenticated_no_trusted_root':
      return 'Huella y firma CMS válidas contra el certificado embebido, pero falta una raíz confiable para autenticar la autoridad TSA emisora.';
    case 'imprint_ok_but_tsa_signature_not_verified':
      return 'La huella coincide, pero la firma criptográfica del token TSA no pudo verificarse.';
    case 'declared_only_no_inclusion_proof_in_eco':
      return 'Referencia declarada en el .ECO, pero el certificado no incluye prueba de inclusión Merkle verificable offline.';
    case 'inclusion_proof_valid_but_log_signature_not_verified':
      return 'Compromiso e inclusión Merkle RFC 6962 válidos, pero la firma del log Rekor no pudo autenticarse con una clave confiable.';
    case 'declared_only_requires_chain_query':
      return 'Transacción declarada en el .ECO; comprobarla requiere consulta externa a la red Polygon.';
    case 'declared_only_ots_proof_not_exported':
      return 'Anclaje declarado en el .ECO, pero la prueba .ots no está exportada en el certificado.';
    case 'confirmed_without_reference':
      return 'Declarado como confirmado pero sin referencia verificable (txid/hash ausente).';
    default:
      return `Declarado en el certificado, pero este verificador no pudo comprobarlo localmente (${reason ?? 'sin prueba exportada'}).`;
  }
}

export function deriveVerificationVerdict(
  result: VerifiableResultInput,
  mismatchNote?: string | null,
): VerificationVerdictView {
  const report = result.proofReport;
  const warnings = Array.from(new Set((result.warnings ?? []).filter(Boolean)));
  const proofOrder: ProofKind[] = ['tsa', 'rekor', 'polygon', 'bitcoin'];

  const proofRows: ProofVerdictRow[] = report
    ? proofOrder.map((kind) => {
        const p = report.proofs[kind];
        const badge = STATE_BADGES[p.state];
        return {
          kind,
          label: PROOF_LABELS[kind],
          state: p.state,
          badgeLabel: badge.label,
          tone: badge.tone,
          detail: describeProofReason(p),
          stageWarning:
            p.covers_current_witness === false && p.state !== 'absent'
              ? 'Esta prueba cubre una etapa anterior del documento, no el testigo final.'
              : undefined,
          verifiedProperties: p.verified_properties,
          unverifiedProperties: p.unverified_properties,
        };
      })
    : [];

  const signersWarning =
    report?.signers.state === 'incomplete'
      ? `Faltan registros de firmantes: el certificado declara ${report.signers.expected} y contiene ${report.signers.present}.`
      : null;

  const isInvalid = !result.valid || report?.any_invalid === true;

  const hasUnverifiedOrPendingProof = proofRows.some(
    (row) => row.state === 'not_verifiable' || row.state === 'pending' || row.state === 'failed',
  );
  const tsaUnverified =
    Boolean(report && report.proofs.tsa.state !== 'absent' && result.timestampValid === false);
  const hasCaveats =
    warnings.length > 0 ||
    hasUnverifiedOrPendingProof ||
    tsaUnverified ||
    Boolean(signersWarning);

  let banner: VerificationVerdictView['banner'];
  if (isInvalid) {
    banner = {
      level: 'invalid',
      title: 'No pudimos validar esta evidencia',
      subtitle:
        mismatchNote ||
        result.errors?.[0] ||
        result.error ||
        'La evidencia presenta inconsistencias o una prueba criptográfica contradice el certificado.',
    };
  } else if (hasCaveats) {
    banner = {
      level: 'verified_with_caveats',
      title: 'Integridad del documento confirmada (con observaciones)',
      subtitle:
        'El documento coincide con el certificado .ECO, pero una o más pruebas externas están pendientes, fallaron o no pudieron verificarse completamente de forma local.',
    };
  } else {
    banner = {
      level: 'verified_full',
      title: 'Documento y evidencia verificados',
      subtitle:
        'El documento coincide con el certificado .ECO y todas las pruebas incluidas fueron verificadas criptográficamente de forma local.',
    };
  }

  const tsaState = report?.proofs.tsa.state;
  const timestampBadge: VerificationVerdictView['timestampBadge'] =
    tsaState === 'verified' || (!report && result.timestampValid === true)
      ? { label: 'Verificado criptográficamente', tone: 'green' }
      : tsaState === 'invalid'
        ? { label: 'Sello inválido', tone: 'red' }
        : tsaState === 'absent'
          ? { label: 'Sin sello TSA', tone: 'gray' }
          : { label: 'Declarado (autoridad TSA no verificada localmente)', tone: 'amber' };

  return {
    banner,
    proofRows,
    signersWarning,
    warnings,
    timestampBadge,
  };
}
