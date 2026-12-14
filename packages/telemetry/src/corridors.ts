import { GeoPointSchema, type GeoPoint } from "@openride/protocol";
import { z } from "zod";

export const CorridorDefinitionSchema = z.object({
  id: z.string().min(2).max(64),
  name: z.string().min(2).max(120),
  city: z.string().min(2).max(80),
  state: z.string().length(2),
  freeFlowSpeedKmh: z.number().positive().max(130),
  captureRadiusMeters: z.number().positive().max(500).default(150),
  directionLabels: z.object({
    forward: z.string().min(2).max(80),
    reverse: z.string().min(2).max(80),
  }),
  waypoints: z.array(GeoPointSchema).min(2),
});
export type CorridorDefinition = z.infer<typeof CorridorDefinitionSchema>;

/**
 * Declarative urban road corridors for Curitiba/PR (Anti-Dodo Code: pure metadata).
 * New cities can be added by loading an external JSON array without changing code.
 */
export const CURITIBA_DEFAULT_CORRIDORS: readonly CorridorDefinition[] = [
  {
    id: "av-das-torres-aeroporto",
    name: "Av. das Torres (Rota Aeroporto)",
    city: "Curitiba",
    state: "PR",
    freeFlowSpeedKmh: 60,
    captureRadiusMeters: 180,
    directionLabels: {
      forward: "Sentido Aeroporto Afonso Pena",
      reverse: "Sentido Centro",
    },
    waypoints: [
      { lat: -25.4368, lng: -49.2596 },
      { lat: -25.4585, lng: -49.2421 },
      { lat: -25.4798, lng: -49.2226 },
      { lat: -25.5045, lng: -49.1992 },
      { lat: -25.5317, lng: -49.1758 },
    ],
  },
  {
    id: "av-batel",
    name: "Av. do Batel",
    city: "Curitiba",
    state: "PR",
    freeFlowSpeedKmh: 45,
    captureRadiusMeters: 140,
    directionLabels: {
      forward: "Sentido Seminário / Ecoville",
      reverse: "Sentido Centro",
    },
    waypoints: [
      { lat: -25.4375, lng: -49.2768 },
      { lat: -25.4418, lng: -49.2862 },
      { lat: -25.4446, lng: -49.2968 },
      { lat: -25.4461, lng: -49.3092 },
    ],
  },
  {
    id: "av-sete-setembro",
    name: "Av. Sete de Setembro",
    city: "Curitiba",
    state: "PR",
    freeFlowSpeedKmh: 40,
    captureRadiusMeters: 140,
    directionLabels: {
      forward: "Sentido Rodoviária / Centro",
      reverse: "Sentido Água Verde / Batel",
    },
    waypoints: [
      { lat: -25.4518, lng: -49.2932 },
      { lat: -25.4462, lng: -49.2815 },
      { lat: -25.4414, lng: -49.2698 },
      { lat: -25.4375, lng: -49.2564 },
    ],
  },
  {
    id: "linha-verde-br476",
    name: "Linha Verde (BR-476)",
    city: "Curitiba",
    state: "PR",
    freeFlowSpeedKmh: 70,
    captureRadiusMeters: 200,
    directionLabels: {
      forward: "Sentido Norte (Atuba)",
      reverse: "Sentido Sul (Pinheirinho)",
    },
    waypoints: [
      { lat: -25.4975, lng: -49.2742 },
      { lat: -25.4755, lng: -49.2546 },
      { lat: -25.4535, lng: -49.2392 },
      { lat: -25.4292, lng: -49.2298 },
      { lat: -25.4055, lng: -49.2225 },
    ],
  },
  {
    id: "av-candido-abreu",
    name: "Av. Cândido de Abreu (Centro Cívico)",
    city: "Curitiba",
    state: "PR",
    freeFlowSpeedKmh: 45,
    captureRadiusMeters: 140,
    directionLabels: {
      forward: "Sentido Cabral / Centro Cívico",
      reverse: "Sentido Centro",
    },
    waypoints: [
      { lat: -25.4284, lng: -49.2733 },
      { lat: -25.4192, lng: -49.2688 },
      { lat: -25.4118, lng: -49.2612 },
      { lat: -25.4067, lng: -49.2528 },
    ],
  },
];

export type { GeoPoint };
