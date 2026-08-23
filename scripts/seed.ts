import { seedLabEngagement } from "@senseready/engine";

if (import.meta.url === `file://${process.argv[1]}`) {
  const engagement = seedLabEngagement();
  console.log(`Seeded ${engagement.id} for ${engagement.clientName}`);
}
