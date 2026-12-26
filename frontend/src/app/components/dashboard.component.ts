import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ApiService } from '../core/api.service';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="page">
      <h1>Security Dashboard</h1>
      <div class="grid" *ngIf="overview; else loading">
        <div class="card"><div class="label">Projects</div><div class="value">{{ overview.projectCount }}</div></div>
        <div class="card"><div class="label">Assets</div><div class="value">{{ overview.assetCount }}</div></div>
        <div class="card"><div class="label">Endpoints</div><div class="value">{{ overview.endpointCount }}</div></div>
        <div class="card"><div class="label">Findings</div><div class="value">{{ totalFindings() }}</div></div>
        <div class="card"><div class="label">Assessments</div><div class="value">{{ overview.assessmentCount }}</div></div>
        <div class="card"><div class="label">Exposure score</div><div class="value">{{ overview.exposureScore }}</div></div>
      </div>
      <ng-template #loading><p>Loading dashboard...</p></ng-template>
      <h2>Findings by severity</h2>
      <table *ngIf="overview">
        <tr><th>Severity</th><th>Count</th></tr>
        <tr *ngFor="let sev of severities"><td>{{ sev }}</td><td>{{ overview.findingsBySeverity[sev] }}</td></tr>
      </table>
      <h2>Recent findings</h2>
      <ul *ngIf="overview">
        <li *ngFor="let f of overview.recentFindings">
          <strong>{{ f.severity }}</strong> - {{ f.title }} <span class="muted">({{ f.status }})</span>
        </li>
      </ul>
      <p class="note">{{ overview.exposureScoreNote }}</p>
    </div>
  `,
  styles: [`
    .page { padding: 1.5rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1rem; }
    .card { border: 1px solid #ccd; border-radius: 8px; padding: 1rem; }
    .label { font-size: .8rem; color: #555; }
    .value { font-size: 1.8rem; font-weight: 700; }
    table { border-collapse: collapse; margin: 1rem 0; }
    th, td { border: 1px solid #ccd; padding: .4rem .8rem; }
    .muted { color: #777; font-size: .85rem; }
    .note { color: #555; font-size: .85rem; margin-top: 2rem; }
  `]
})
export class DashboardComponent implements OnInit {
  overview: any = null;
  severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

  constructor(private api: ApiService) {}

  ngOnInit() {
    this.api.overview().subscribe({ next: (res) => this.overview = res });
  }

  totalFindings(): number {
    if (!this.overview?.findingsBySeverity) return 0;
    return Object.values(this.overview.findingsBySeverity).reduce((a: any, b: any) => a + b, 0) as number;
  }
}
