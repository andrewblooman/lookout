"use client";

import { useParams } from "next/navigation";
import { IntelligenceProfile } from "@/components/IntelligenceProfile";
import { useCampaignDetail } from "@/lib/hooks/useQuery";

export default function DetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data, isLoading } = useCampaignDetail(id);
  return <IntelligenceProfile kind="campaign" id={id} item={data} loading={isLoading}/>;
}
