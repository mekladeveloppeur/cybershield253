/* Radar d'accueil : animation d'illustration, sans lien avec de vraies alertes. */
(function(){
'use strict';
var cv=document.querySelector('.hero canvas');if(!cv||!cv.getContext)return;
var root=document.documentElement,paused=matchMedia('(prefers-reduced-motion:reduce)').matches;
var TH=['Force brute','Hameçonnage','Logiciel malveillant','Scan de ports','Compte volé','Injection SQL'];
function Radar(cv){
 var host=cv.parentNode,copy=host.querySelector('.copy'),pic=host.querySelector('.me'),g=cv.getContext('2d'),W,H,cx,cy,r0,R,E=[],D=[],Q=[],t=0,next=.6,vis=false,px=-1e4,py=0,pulse=-9,ti=0,TAU=6.28318;
 function spawn(e,far){e.a=Math.random()*TAU;e.r=far?R*(.85+Math.random()*.15):r0+Math.random()*(R-r0);e.v=9+Math.random()*20;e.k=.7+Math.random()*.6;e.c=Math.random()<.18?'#ffffff':Math.random()<.5?'#74bdf8':'#3b8fe0';return e}
 this.resize=function(){var d=Math.min(devicePixelRatio||1,2),b=host.getBoundingClientRect(),q=pic.getBoundingClientRect(),c=copy.getBoundingClientRect();W=host.clientWidth;H=host.clientHeight;cv.width=W*d;cv.height=H*d;g.setTransform(d,0,0,d,0,0);
  cx=q.left-b.left+q.width/2;cy=q.top-b.top+q.height/2;r0=q.width*.61;var side=c.right<=q.left;R=side?Math.min(q.left+q.width/2-c.right-10,r0*2.3):Math.max(r0*1.3,q.top+q.height/2-c.bottom-14);
  E=[];for(var i=0,m=W<700?90:190;i<m;i++)E.push(spawn({},0));D=[];for(i=0;i<W*H/9000;i++)D.push([Math.random()*W,Math.random()*H,3+Math.random()*7]);Q=[];next=.3};
 host.addEventListener('pointermove',function(e){var b=host.getBoundingClientRect();px=e.clientX-b.left;py=e.clientY-b.top});
 host.addEventListener('pointerleave',function(){px=-1e4});
 host.addEventListener('pointerdown',function(e){if(!e.target.closest('a,button'))pulse=t});
 function behind(sw,a){return ((sw-a)%TAU+TAU)%TAU}
 function threat(){for(var i=0;i<30;i++){var a=Math.random()*TAU,q=r0+(R-r0)*(.6+Math.random()*.3),x=cx+Math.cos(a)*q,y=cy+Math.sin(a)*q;
   if(x<cx-R+30||x>W-150||y<50||y>H-60)continue;if(Q.some(function(o){return Math.abs(o.y-y)<56&&Math.abs(o.x-x)<210}))continue;
   var lx=Math.max(x-16,Math.min(cx,x+185)),ly=Math.max(y-16,Math.min(cy,y+16));if(Math.sqrt((lx-cx)*(lx-cx)+(ly-cy)*(ly-cy))<r0*.84+(W<700?4:26))continue;
   Q.push({a:a,r:q,x:x,y:y,n:TH[ti++%TH.length],s:0,t:t});return}}
 function step(dt){t+=dt;next-=dt;if(next<0&&Q.length<(W<700?2:4)){threat();next=1.1+Math.random()*1.3}
  D.forEach(function(p){p[1]-=p[2]*dt;if(p[1]<-4)p[1]=H+4});
  E.forEach(function(e){e.r-=e.v*dt;e.a+=dt*.03;if(e.r<r0+3)spawn(e,1)});
  var sw=t*1.15;Q=Q.filter(function(q){var hit=behind(sw,q.a)<.12||Math.abs((t-pulse)*620-q.r)<24;
   if(!q.s&&hit){q.s=1;q.t=t}else if(q.s===1&&t-q.t>1.9){q.s=2;q.t=t}
   if(q.s<2){if(W>=700)q.r-=dt*5;q.x=cx+Math.cos(q.a)*q.r;q.y=cy+Math.sin(q.a)*q.r}
   return !(q.s===2&&t-q.t>2)})}
 this.draw=function(n,dt){if(!vis&&dt)return;step(dt);var sw=t*1.15,i;g.clearRect(0,0,W,H);g.lineCap='round';
  g.fillStyle='#74bdf8';g.globalAlpha=.28;D.forEach(function(p){g.fillRect(p[0],p[1],1.6,1.6)});
  /* grille */
  g.strokeStyle='#74bdf8';g.lineWidth=1;for(i=1;i<=3;i++){g.globalAlpha=.26-.04*i;g.beginPath();g.arc(cx,cy,r0+(R-r0)*i/3,0,TAU);g.stroke()}
  g.globalAlpha=.3;for(i=0;i<72;i++){var a=i*TAU/72,l=i%6?5:12,c=Math.cos(a),z=Math.sin(a);g.beginPath();g.moveTo(cx+c*R,cy+z*R);g.lineTo(cx+c*(R-l),cy+z*(R-l));g.stroke()}
  g.globalAlpha=.12;for(i=0;i<4;i++){a=i*TAU/4+TAU/8;g.beginPath();g.moveTo(cx+Math.cos(a)*r0,cy+Math.sin(a)*r0);g.lineTo(cx+Math.cos(a)*R,cy+Math.sin(a)*R);g.stroke()}
  /* balayage */
  if(g.createConicGradient){var G=g.createConicGradient(sw,cx,cy);G.addColorStop(0,'rgba(116,189,248,0)');G.addColorStop(.8,'rgba(116,189,248,0)');G.addColorStop(1,'rgba(116,189,248,.42)');g.globalAlpha=1;g.fillStyle=G;g.beginPath();g.arc(cx,cy,R,0,TAU);g.arc(cx,cy,r0,0,TAU,true);g.fill()}
  g.globalAlpha=.95;g.lineWidth=2;g.beginPath();g.moveTo(cx+Math.cos(sw)*r0,cy+Math.sin(sw)*r0);g.lineTo(cx+Math.cos(sw)*R,cy+Math.sin(sw)*R);g.stroke();
  /* onde du clic */
  var pr=(t-pulse)*620;if(pr<R){g.globalAlpha=1-pr/R*.7;g.lineWidth=3;g.beginPath();g.arc(cx,cy,Math.max(1,pr),0,TAU);g.stroke()}
  /* evenements */
  E.forEach(function(e){var c=Math.cos(e.a),z=Math.sin(e.a),x=cx+c*e.r,y=cy+z*e.r,h=Math.exp(-behind(sw,e.a)*1.5)+Math.max(0,1-Math.abs(pr-e.r)/50),dx=x-px,dy=y-py,d=Math.sqrt(dx*dx+dy*dy)||1;
   if(d<120){var f=(1-d/120)*34;x+=dx/d*f;y+=dy/d*f}
   var l=(2+h*4)*e.k,o=Math.min(1,(e.r-r0)/22)*Math.min(1,(R-e.r)/18+.1);g.globalAlpha=Math.max(0,Math.min(1,(.3+h*.7)*o));g.strokeStyle=e.c;g.lineWidth=(1.7+h)*e.k;g.beginPath();g.moveTo(x-c*l,y-z*l);g.lineTo(x+c*l,y+z*l);g.stroke()});
  /* menaces */
  g.font='600 15px Instrument,sans-serif';g.textBaseline='middle';
  Q.forEach(function(q){var u=t-q.t,x=q.x,y=q.y,o,col;
   if(!q.s){g.globalAlpha=.8;g.fillStyle='#74bdf8';g.beginPath();g.arc(x,y,3,0,TAU);g.fill();return}
   if(q.s===1){col='#ff6b76';o=Math.min(1,u*5)}else{col='#5fdc88';o=Math.min(1,(2-u)*2)}
   o=Math.max(0,o);var b=12+(q.s===1?Math.max(0,1-u*4)*22:0),k=5,c=Math.cos(q.a),z=Math.sin(q.a);g.strokeStyle=g.fillStyle=col;g.globalAlpha=o;g.lineWidth=2.2;
   [ [-1,-1],[1,-1],[1,1],[-1,1]].forEach(function(m){g.beginPath();g.moveTo(x+m[0]*b,y+m[1]*(b-k));g.lineTo(x+m[0]*b,y+m[1]*b);g.lineTo(x+m[0]*(b-k),y+m[1]*b);g.stroke()});
   g.beginPath();g.arc(x,y,4,0,TAU);g.fill();
   if(q.s===2&&u<.55){g.globalAlpha=1-u/.55;g.lineWidth=3;g.beginPath();g.moveTo(cx+c*r0,cy+z*r0);g.lineTo(x,y);g.stroke();g.lineWidth=2;g.beginPath();g.arc(x,y,12+u*60,0,TAU);g.stroke();g.beginPath();g.arc(cx,cy,r0,q.a-.35,q.a+.35);g.lineWidth=5;g.stroke()}
   var s=q.s===1?q.n:'Bloqué',w=g.measureText(s).width;g.globalAlpha=o*.92;g.fillStyle='#07182f';g.fillRect(x+19,y-13,w+14,26);g.globalAlpha=o;g.fillStyle=col;g.fillText(s,x+26,y+1)});
  g.globalAlpha=1};
 this.resize();for(var i=0;i<130;i++)step(.05);
 var me=this;if('IntersectionObserver' in window)new IntersectionObserver(function(r){vis=r[0].isIntersecting;if(vis&&paused)me.draw(0,0)}).observe(host);else vis=true}

function boot(){
 var radar=new Radar(cv),prev=performance.now(),to,pb=document.querySelector('.pause');
 function loop(n){if(!paused){var dt=Math.min(.05,(n-prev)/1000);radar.draw(n,dt||.001)}prev=n;requestAnimationFrame(loop)}
 radar.draw(0,0);requestAnimationFrame(loop);
 addEventListener('resize',function(){clearTimeout(to);to=setTimeout(function(){radar.resize();if(paused)radar.draw(0,0)},120)});
 function etat(){root.classList.toggle('paused',paused);pb.setAttribute('aria-pressed',paused)}
 pb.onclick=function(){paused=!paused;etat()};etat();
}
(document.fonts&&document.fonts.ready?document.fonts.ready:Promise.resolve()).then(boot);
})();
