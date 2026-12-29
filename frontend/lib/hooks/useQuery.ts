import { keepPreviousData, useInfiniteQuery, useQuery as useTanQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import type {
  Actor, TopActor, Campaign, IOC, CVE, NewsArticle, Feed, FeedType,
  DashboardSummary, HeatmapPoint, Paginated, IOCSummary,
  GraphData, Report, ReportCreate,
  TrendingAttack, Malware,
} from "@/types";

// Dashboard
export const useDashboardSummary = () =>
  useTanQuery<DashboardSummary>({
    queryKey: ["dashboard", "summary"],
    queryFn: () => api.get("/api/v1/dashboard/summary"),
    refetchInterval: 60_000,
  });

export const useHeatmap = (layer: string, days: string) =>
  useTanQuery<{ points: HeatmapPoint[]; unmapped:number; error?:string; release?:string; as_of?:string }>({
    queryKey: ["dashboard", "heatmap", layer, days],
    queryFn: () => api.get(`/api/v1/dashboard/heatmap?layer=${layer}&days=${days}`),
    refetchInterval: 300_000,
    staleTime: 300_000,
  });

// Actors
export const useActors = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<Actor> & { letters: Record<string, number> }>({
    queryKey: ["actors", params],
    placeholderData: keepPreviousData,
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/actors${qs}`);
    },
  });

export const useTopActors = () =>
  useTanQuery<{ days: number; items: TopActor[] }>({
    queryKey: ["actors", "top"],
    queryFn: () => api.get("/api/v1/actors/top"),
  });

// Campaigns
export const useCampaigns = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<Campaign>>({
    queryKey: ["campaigns", params],
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/campaigns${qs}`);
    },
  });

export const useCampaignPages = (params: Record<string, string>) =>
  useInfiniteQuery({
    queryKey: ["campaigns", "pages", params],
    queryFn: ({ pageParam }) => api.get<Paginated<Campaign> & { sparse: number }>(
      "/api/v1/campaigns?" + new URLSearchParams({ ...params, limit: "40", skip: String(pageParam) })),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, page) => n + page.items.length, 0);
      return last.items.length && loaded < last.total ? loaded : undefined;
    },
    placeholderData: keepPreviousData,
  });

export const useCampaignTrend = (params: Record<string, string>) =>
  useTanQuery<{ month: string; count: number }[]>({
    queryKey: ["campaigns", "trend", params],
    queryFn: () => api.get("/api/v1/campaigns/trend?" + new URLSearchParams(params)),
    placeholderData: keepPreviousData,
  });

// IOCs
export const useIOCSummary = () =>
  useTanQuery<IOCSummary>({
    queryKey: ["iocs", "summary"],
    queryFn: () => api.get("/api/v1/iocs/summary"),
    staleTime: 60_000,
  });

export const useIOCs = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<IOC>>({
    queryKey: ["iocs", params],
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/iocs${qs}`);
    },
  });

// CVEs
export const useCVEs = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<CVE>>({
    queryKey: ["cves", params],
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/cves${qs}`);
    },
  });

// News
export const useNews = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<NewsArticle>>({
    queryKey: ["news", params],
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/news${qs}`);
    },
  });

// Feeds
export const useFeeds = () =>
  useTanQuery<Paginated<Feed>>({
    queryKey: ["feeds"],
    queryFn: () => api.get("/api/v1/feeds"),
  });

export const useFeedTypes = () =>
  useTanQuery<FeedType[]>({
    queryKey: ["feed-types"],
    queryFn: () => api.get("/api/v1/feeds/types"),
    staleTime: Infinity,
  });

export const useCreateFeed = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (data: unknown) => api.post<Feed>("/api/v1/feeds", data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["feeds"] }),
  });
};

export const useUpdateFeed = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, data }: { id: string; data: unknown }) =>
      api.put<Feed>(`/api/v1/feeds/${id}`, data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["feeds"] }),
  });
};

export const useDeleteFeed = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/feeds/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["feeds"] }),
  });
};

export const useTriggerFeed = () =>
  useMutation({
    mutationFn: (id: string) => api.post(`/api/v1/feeds/${id}/trigger`),
  });

// Trending attacks
export const useTrending = () =>
  useTanQuery<TrendingAttack[]>({
    queryKey: ["trending"],
    queryFn: () => api.get("/api/v1/dashboard/trending"),
    staleTime: 300_000,
    refetchInterval: 3_600_000,
  });

export const useTrendDetail = (id: string) =>
  useTanQuery<TrendingAttack>({
    queryKey: ["trending", id],
    queryFn: () => api.get(`/api/v1/dashboard/trending/${id}`),
    enabled: !!id,
    staleTime: 300_000,
  });

// Graph
export const useGraph = (params: string) =>
  useTanQuery<GraphData>({
    queryKey: ["graph", params],
    queryFn: () => api.get("/api/v1/graph?" + params),
    staleTime: 300_000,
  });

// Reports
export const useReports = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<Report>>({
    queryKey: ["reports", params],
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/reports${qs}`);
    },
  });

export const useCreateReport = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (data: ReportCreate) => api.post<Report>("/api/v1/reports", data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["reports"] }),
  });
};

export const useUpdateReport = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<ReportCreate> }) =>
      api.put<Report>(`/api/v1/reports/${id}`, data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["reports"] }),
  });
};

export const useDeleteReport = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/reports/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["reports"] }),
  });
};

// Actor detail
export const useActorDetail = (id: string) =>
  useTanQuery<Actor>({
    queryKey: ["actors", id],
    queryFn: () => api.get(`/api/v1/actors/${id}`),
    enabled: !!id,
  });

// Campaign detail
export const useCampaignDetail = (id: string) =>
  useTanQuery<Campaign>({
    queryKey: ["campaigns", id],
    queryFn: () => api.get(`/api/v1/campaigns/${id}`),
    enabled: !!id,
  });

// Malware
export const useMalware = (params?: Record<string, string | number>) =>
  useTanQuery<Paginated<Malware>>({
    queryKey: ["malware", params],
    queryFn: () => {
      const qs = params ? "?" + new URLSearchParams(params as Record<string, string>).toString() : "";
      return api.get(`/api/v1/malware${qs}`);
    },
  });

export const useMalwareDetail = (id: string) =>
  useTanQuery<Malware>({
    queryKey: ["malware", id],
    queryFn: () => api.get(`/api/v1/malware/${id}`),
    enabled: !!id,
  });

export const useCVEDetail = (id: string) =>
  useTanQuery<CVE>({
    queryKey: ["cves", id],
    queryFn: () => api.get(`/api/v1/cves/${id}`),
    enabled: !!id,
  });

export const useActorIOCs = (actorId: string) =>
  useTanQuery<Paginated<IOC>>({
    queryKey: ["iocs", "actor", actorId],
    queryFn: () => api.get(`/api/v1/iocs?actor_id=${actorId}&limit=100`),
    enabled: !!actorId,
  });

export const useCampaignIOCs = (campaignId: string) =>
  useTanQuery<Paginated<IOC>>({
    queryKey: ["iocs", "campaign", campaignId],
    queryFn: () => api.get(`/api/v1/iocs?campaign_id=${campaignId}&limit=100`),
    enabled: !!campaignId,
  });

export const useActorCampaigns = (actorId: string) =>
  useTanQuery<Paginated<Campaign>>({
    queryKey: ["campaigns", "actor", actorId],
    queryFn: () => api.get(`/api/v1/campaigns?actor_id=${actorId}&limit=50`),
    enabled: !!actorId,
  });

export const useCampaignMalware = (campaignId: string) =>
  useTanQuery<Paginated<Malware>>({
    queryKey: ["malware", "campaign", campaignId],
    queryFn: () => api.get(`/api/v1/malware?campaign_id=${campaignId}&limit=20`),
    enabled: !!campaignId,
  });
