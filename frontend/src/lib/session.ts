/** Session and first-run queries shared by the gate and the shell. */
import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../api";

export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await api.me();
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: 1,
  });
}

export function useSetupStatus() {
  return useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus, staleTime: 30_000, retry: 2 });
}

export function useIsAdmin(): boolean {
  return useMe().data?.role === "admin";
}
