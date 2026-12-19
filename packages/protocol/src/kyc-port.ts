export type DriverVerificationStatus =
  | "PENDING_DOCUMENTS"
  | "UNDER_REVIEW"
  | "APPROVED"
  | "REJECTED"
  | "SUSPENDED";

export type KycDocumentKind = "cnh_ear" | "app_insurance" | "vehicle_crlv";

export type KycVerificationMethod =
  | "cdt_vio_manual"
  | "serpro_datavalid"
  | "kyc_provider_api";

export type CnhCategory = "A" | "B" | "C" | "D" | "E" | "AB" | "AC" | "AD" | "AE";

export interface DriverVerificationRecord {
  driverId: string;
  status: DriverVerificationStatus;
  earConfirmed: boolean;
  crlvConfirmed: boolean;
  appInsuranceConfirmed: boolean;
  cnhCategory?: CnhCategory;
  cnhExpiresAtIso?: string;
  crlvExerciseYear?: number;
  crlvExpiresAtIso?: string;
  verificationMethod?: KycVerificationMethod;
  reviewerNote?: string;
  submittedAtIso?: string;
  reviewedAtIso?: string;
  docsPurgedAtIso?: string;
  updatedAtIso: string;
}

export interface KycDocumentMetadata {
  docId: string;
  driverId: string;
  kind: KycDocumentKind;
  mimeType: "application/pdf" | "image/jpeg" | "image/png";
  byteSize: number;
  sha256: string;
  uploadedAtIso: string;
  purgedAtIso?: string;
}

export interface AutomatedKycCheckInput {
  driverId: string;
  cnhDocumentBuffer: Buffer;
  mimeType: "application/pdf" | "image/jpeg" | "image/png";
}

export interface AutomatedKycCheckResult {
  supported: boolean;
  earConfirmed?: boolean;
  cnhCategory?: CnhCategory;
  cnhExpiresAtIso?: string;
  method: KycVerificationMethod;
  note?: string;
}

/**
 * Pluggable KYC verification port.
 * Default pilot implementation uses CDT PDF / SERPRO Vio manual review + automatic AES-256-GCM purge;
 * production deployments with CNPJ can plug SERPRO Datavalid / Caf / Unico behind this same port.
 */
export interface DriverKycPort {
  evaluateDocument?(input: AutomatedKycCheckInput): Promise<AutomatedKycCheckResult>;
}
