import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  fetchAibomDossier,
  fetchAibomSettings,
  fetchAibomState,
  fetchAibomTopology,
  startAibomScan,
  startAibomSetup,
  updateAibomAutoUpdate,
} from "./api";
import type { AibomSettings, AibomState } from "./types";

const STATE_KEY = ["aibom", "state"] as const;
const SETTINGS_KEY = ["aibom", "settings"] as const;
const TOPOLOGY_KEY = ["aibom", "topology"] as const;
const DOSSIER_KEY = ["aibom", "dossier"] as const;

export function useAibomState() {
  return useQuery({
    queryKey: STATE_KEY,
    queryFn: fetchAibomState,
    staleTime: 1_000,
    refetchInterval: 10_000,
  });
}

export function useAibomTopology(runId: string | null | undefined) {
  return useQuery({
    queryKey: [...TOPOLOGY_KEY, runId ?? ""],
    queryFn: fetchAibomTopology,
    enabled: Boolean(runId),
    staleTime: Number.POSITIVE_INFINITY,
  });
}

export function useAibomDossier(runId: string | null | undefined) {
  return useQuery({
    queryKey: [...DOSSIER_KEY, runId ?? ""],
    queryFn: fetchAibomDossier,
    enabled: Boolean(runId),
    staleTime: Number.POSITIVE_INFINITY,
  });
}

export function useAibomSettings() {
  return useQuery({
    queryKey: SETTINGS_KEY,
    queryFn: fetchAibomSettings,
    staleTime: 30_000,
  });
}

export function useUpdateAibomAutoUpdate() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: updateAibomAutoUpdate,
    onSuccess: (settings: AibomSettings) => {
      queryClient.setQueryData(SETTINGS_KEY, settings);
      const current = queryClient.getQueryData<AibomState>(STATE_KEY);
      if (current) {
        queryClient.setQueryData(STATE_KEY, { ...current, settings });
      }
    },
  });
}

export function useStartAibomScan() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: startAibomScan,
    onSuccess: (state: AibomState) => {
      queryClient.setQueryData(STATE_KEY, state);
    },
  });
}

export function useStartAibomSetup() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: startAibomSetup,
    onSuccess: (state: AibomState) => {
      queryClient.setQueryData(STATE_KEY, state);
    },
  });
}
