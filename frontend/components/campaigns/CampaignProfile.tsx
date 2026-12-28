"use client";

import { IntelligenceProfile } from "@/components/IntelligenceProfile";
import { useCampaignDetail } from "@/lib/hooks/useQuery";

export function CampaignProfile({ id }: { id: string }) {
  const { data, isLoading } = useCampaignDetail(id);
  return <IntelligenceProfile kind="campaign" id={id} item={data} loading={isLoading} />;
}
