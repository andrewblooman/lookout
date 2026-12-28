"use client";

import { useParams } from "next/navigation";
import { IntelligenceProfile } from "@/components/IntelligenceProfile";
import { useActorDetail } from "@/lib/hooks/useQuery";

export default function DetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data, isLoading } = useActorDetail(id);
  return <IntelligenceProfile kind="actor" id={id} item={data} loading={isLoading}/>;
}
