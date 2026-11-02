import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "@/shared/api/client";

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      retry: (count, e) => !(e instanceof ApiError && [401, 403, 404, 422].includes(e.status)) && count < 2,
    },
    mutations: { retry: false },
  },
});
