"use client";

import { useParams } from "next/navigation";
import { CampaignProfile } from "@/components/campaigns/CampaignProfile";

export default function DetailPage() {
  const { id } = useParams<{ id: string }>();
  return <CampaignProfile id={id} />;
}
