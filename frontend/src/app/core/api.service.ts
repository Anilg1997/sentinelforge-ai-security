import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable } from 'rxjs';
import { AuthService } from './auth.service';

@Injectable({ providedIn: 'root' })
export class ApiService {
  constructor(private http: HttpClient, private auth: AuthService) {}

  private headers(): HttpHeaders {
    const token = this.auth.token();
    return token ? new HttpHeaders({ Authorization: `Bearer ${token}` }) : new HttpHeaders();
  }

  get<T>(path: string): Observable<T> {
    return this.http.get<T>(path, { headers: this.headers() });
  }

  post<T>(path: string, body: any): Observable<T> {
    return this.http.post<T>(path, body, { headers: this.headers() });
  }

  patch<T>(path: string, body: any): Observable<T> {
    return this.http.patch<T>(path, body, { headers: this.headers() });
  }

  login(username: string, password: string): Observable<any> {
    return this.http.post<any>('/api/v1/auth/login', { username, password });
  }

  listProjects(): Observable<any[]> {
    return this.get<any[]>('/api/v1/projects');
  }

  createProject(name: string, description: string): Observable<any> {
    return this.post<any>('/api/v1/projects', { name, description });
  }

  addTarget(projectId: string, type: string, value: string): Observable<any> {
    return this.post<any>(`/api/v1/projects/${projectId}/targets`, { type, value });
  }

  listFindings(projectId: string): Observable<any[]> {
    return this.get<any[]>(`/api/v1/projects/${projectId}/findings`);
  }

  listAgents(): Observable<any[]> {
    return this.get<any[]>('/api/v1/agents');
  }

  runAgent(projectId: string, agentName: string, assessmentId: string | null, instruction: string): Observable<any> {
    return this.post<any>(`/api/v1/projects/${projectId}/agents/${agentName}/run`,
      { assessmentId, instruction });
  }

  listAgentRuns(projectId: string): Observable<any[]> {
    return this.get<any[]>(`/api/v1/projects/${projectId}/agents/runs`);
  }

  overview(projectId?: string): Observable<any> {
    const suffix = projectId ? `?projectId=${projectId}` : '';
    return this.get<any>(`/api/v1/dashboard/overview${suffix}`);
  }
}
