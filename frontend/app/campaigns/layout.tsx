import { CampaignBrowser } from "@/components/campaigns/CampaignBrowser";

export default function CampaignsLayout({ children }: { children: React.ReactNode }) {
  return <CampaignBrowser>{children}</CampaignBrowser>;
}
