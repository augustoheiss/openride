import type { VehicleClass } from "@openride/protocol";

export type VehicleFeatureCode =
  | "big_trunk"
  | "seven_seats"
  | "ac_dual"
  | "pet_friendly"
  | "child_seat"
  | "electric_hybrid"
  | "armored"
  | "executive_leather"
  | "wifi_charger";

export interface VehicleFeatureOption {
  code: VehicleFeatureCode;
  label: string;
  description: string;
}

export interface VehicleCatalogModel {
  id: string;
  brand: string;
  model: string;
  displayName: string;
  vehicleClass: VehicleClass;
  defaultFeatures?: VehicleFeatureCode[];
}

export const VEHICLE_FEATURE_OPTIONS: readonly VehicleFeatureOption[] = [
  { code: "big_trunk", label: "Porta-malas grande", description: "Ideal para malas de aeroporto (450L+)" },
  { code: "seven_seats", label: "6 ou 7 lugares", description: "Família ou grupo maior" },
  { code: "ac_dual", label: "Ar-condicionado potente / dual", description: "Conforto térmico traseiro" },
  { code: "pet_friendly", label: "Aceita pet (caixa/manta)", description: "Motorista preparado para animais" },
  { code: "child_seat", label: "Cadeirinha / Isofix", description: "Transporte infantil seguro" },
  { code: "electric_hybrid", label: "Elétrico / Híbrido", description: "Baixo ruído e emissão zero/reduzida" },
  { code: "armored", label: "Veículo blindado", description: "Segurança executiva reforçada" },
  { code: "executive_leather", label: "Bancos em couro / Executivo", description: "Padrão executivo" },
  { code: "wifi_charger", label: "Carregador USB-C / Wi-Fi", description: "Para trabalhar durante o trajeto" },
] as const;

export const VALID_VEHICLE_FEATURES = new Set<string>(
  VEHICLE_FEATURE_OPTIONS.map((f) => f.code),
);

export function sanitizeVehicleFeatures(raw: unknown): VehicleFeatureCode[] {
  if (!Array.isArray(raw)) return [];
  const unique = new Set<VehicleFeatureCode>();
  for (const item of raw) {
    const clean = String(item ?? "").trim().toLowerCase();
    if (VALID_VEHICLE_FEATURES.has(clean)) {
      unique.add(clean as VehicleFeatureCode);
    }
  }
  return [...unique];
}

export function normalizeVehicleModelKey(raw?: string): string {
  return String(raw ?? "")
    .trim()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

const RAW_MODELS: Array<[string, string, VehicleClass, VehicleFeatureCode[]?]> = [
  // Toyota
  ["Toyota", "Corolla", "executive", ["big_trunk", "executive_leather"]],
  ["Toyota", "Corolla Hybrid", "executive", ["big_trunk", "electric_hybrid", "executive_leather"]],
  ["Toyota", "Corolla Cross", "suv", ["big_trunk"]],
  ["Toyota", "Yaris Sedan", "sedan", ["big_trunk"]],
  ["Toyota", "Yaris Hatch", "sedan"],
  ["Toyota", "Etios Sedan", "sedan", ["big_trunk"]],
  ["Toyota", "RAV4 Hybrid", "suv", ["big_trunk", "electric_hybrid"]],
  ["Toyota", "SW4 (7 lugares)", "suv", ["seven_seats", "big_trunk"]],
  ["Toyota", "Camry", "executive", ["big_trunk", "executive_leather"]],
  // Honda
  ["Honda", "Civic", "executive", ["big_trunk", "executive_leather"]],
  ["Honda", "City Sedan", "sedan", ["big_trunk"]],
  ["Honda", "City Hatch", "sedan"],
  ["Honda", "HR-V", "suv", ["big_trunk"]],
  ["Honda", "ZR-V", "suv", ["big_trunk"]],
  ["Honda", "CR-V", "suv", ["big_trunk", "executive_leather"]],
  ["Honda", "Fit", "sedan"],
  // Chevrolet
  ["Chevrolet", "Onix Plus", "sedan", ["big_trunk"]],
  ["Chevrolet", "Onix", "sedan"],
  ["Chevrolet", "Spin (7 lugares)", "van", ["seven_seats", "big_trunk"]],
  ["Chevrolet", "Tracker", "suv"],
  ["Chevrolet", "Cruze", "executive", ["big_trunk"]],
  ["Chevrolet", "Equinox", "suv", ["big_trunk"]],
  ["Chevrolet", "Cobalt", "sedan", ["big_trunk"]],
  ["Chevrolet", "Prisma", "sedan", ["big_trunk"]],
  // Volkswagen
  ["Volkswagen", "Virtus", "sedan", ["big_trunk"]],
  ["Volkswagen", "Voyage", "sedan", ["big_trunk"]],
  ["Volkswagen", "Polo", "sedan"],
  ["Volkswagen", "T-Cross", "suv"],
  ["Volkswagen", "Nivus", "suv"],
  ["Volkswagen", "Taos", "suv", ["big_trunk"]],
  ["Volkswagen", "Jetta", "executive", ["big_trunk", "executive_leather"]],
  ["Volkswagen", "Tiguan Allspace (7 lugares)", "suv", ["seven_seats", "big_trunk"]],
  // Hyundai
  ["Hyundai", "HB20S", "sedan", ["big_trunk"]],
  ["Hyundai", "HB20", "sedan"],
  ["Hyundai", "Creta", "suv"],
  ["Hyundai", "Tucson", "suv", ["big_trunk"]],
  ["Hyundai", "Elantra", "executive", ["big_trunk"]],
  ["Hyundai", "Santa Fe", "suv", ["seven_seats", "big_trunk"]],
  // Fiat
  ["Fiat", "Cronos", "sedan", ["big_trunk"]],
  ["Fiat", "Argo", "sedan"],
  ["Fiat", "Fastback", "suv", ["big_trunk"]],
  ["Fiat", "Pulse", "suv"],
  ["Fiat", "Grand Siena", "sedan", ["big_trunk"]],
  ["Fiat", "Doblo (7 lugares)", "van", ["seven_seats", "big_trunk"]],
  ["Fiat", "Scudo / Ducato", "van", ["seven_seats", "big_trunk"]],
  // Nissan
  ["Nissan", "Versa", "sedan", ["big_trunk"]],
  ["Nissan", "Sentra", "executive", ["big_trunk", "executive_leather"]],
  ["Nissan", "Kicks", "suv"],
  // Renault
  ["Renault", "Logan", "sedan", ["big_trunk"]],
  ["Renault", "Sandero", "sedan"],
  ["Renault", "Duster", "suv", ["big_trunk"]],
  ["Renault", "Kardian", "suv"],
  ["Renault", "Oroch", "suv"],
  ["Renault", "Master Van", "van", ["seven_seats", "big_trunk"]],
  // Jeep
  ["Jeep", "Compass", "suv", ["big_trunk", "executive_leather"]],
  ["Jeep", "Renegade", "suv"],
  ["Jeep", "Commander (7 lugares)", "suv", ["seven_seats", "big_trunk", "executive_leather"]],
  // BYD
  ["BYD", "Dolphin Mini", "sedan", ["electric_hybrid"]],
  ["BYD", "Dolphin", "sedan", ["electric_hybrid"]],
  ["BYD", "Dolphin Plus", "executive", ["electric_hybrid"]],
  ["BYD", "King", "executive", ["big_trunk", "electric_hybrid"]],
  ["BYD", "Song Plus / Pro", "suv", ["big_trunk", "electric_hybrid"]],
  ["BYD", "Yuan Plus", "suv", ["electric_hybrid"]],
  ["BYD", "Seal", "executive", ["electric_hybrid", "executive_leather"]],
  // Caoa Chery / GWM
  ["Caoa Chery", "Arrizo 6", "executive", ["big_trunk"]],
  ["Caoa Chery", "Tiggo 5x", "suv"],
  ["Caoa Chery", "Tiggo 7", "suv", ["big_trunk"]],
  ["Caoa Chery", "Tiggo 8 (7 lugares)", "suv", ["seven_seats", "big_trunk", "executive_leather"]],
  ["GWM", "Haval H6", "suv", ["big_trunk", "electric_hybrid"]],
  ["GWM", "Ora 03", "sedan", ["electric_hybrid"]],
  // Peugeot / Citroen
  ["Peugeot", "208", "sedan"],
  ["Peugeot", "2008", "suv"],
  ["Peugeot", "3008", "suv", ["big_trunk", "executive_leather"]],
  ["Citroen", "C3 Aircross (7 lugares)", "suv", ["seven_seats", "big_trunk"]],
  ["Citroen", "C4 Cactus", "suv"],
  ["Citroen", "Basalt", "suv", ["big_trunk"]],
  // Ford / Kia / Mitsubishi
  ["Ford", "Ka Sedan", "sedan", ["big_trunk"]],
  ["Ford", "Territory", "suv", ["big_trunk"]],
  ["Ford", "Fusion", "executive", ["big_trunk", "executive_leather"]],
  ["Kia", "Cerato", "executive", ["big_trunk"]],
  ["Kia", "Sportage", "suv", ["big_trunk"]],
  ["Kia", "Carnival (8 lugares)", "van", ["seven_seats", "big_trunk", "executive_leather"]],
  ["Mitsubishi", "Eclipse Cross", "suv"],
  ["Mitsubishi", "Outlander (7 lugares)", "suv", ["seven_seats", "big_trunk"]],
  // Premium / Executivo / Vans
  ["Mercedes-Benz", "Classe C", "executive", ["executive_leather"]],
  ["Mercedes-Benz", "Classe E", "executive", ["executive_leather", "big_trunk"]],
  ["Mercedes-Benz", "Sprinter Van", "van", ["seven_seats", "big_trunk"]],
  ["Mercedes-Benz", "Vito Tourer", "van", ["seven_seats", "big_trunk", "executive_leather"]],
  ["BMW", "Série 3 (320i)", "executive", ["executive_leather"]],
  ["BMW", "X1 / X3", "suv", ["executive_leather", "big_trunk"]],
  ["Audi", "A3 Sedan", "executive", ["executive_leather"]],
  ["Audi", "A4 / Q3 / Q5", "executive", ["executive_leather", "big_trunk"]],
  ["Volvo", "XC40 / EX30", "suv", ["electric_hybrid", "executive_leather"]],
  ["Volvo", "XC60", "suv", ["electric_hybrid", "executive_leather", "big_trunk"]],
];

export const BRAZIL_VEHICLE_CATALOG: readonly VehicleCatalogModel[] = RAW_MODELS.map(
  ([brand, model, vehicleClass, defaultFeatures]) => ({
    id: normalizeVehicleModelKey(`${brand} ${model}`).replace(/\s+/g, "-"),
    brand,
    model,
    displayName: `${brand} ${model}`,
    vehicleClass,
    defaultFeatures,
  }),
);
