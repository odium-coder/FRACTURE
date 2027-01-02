//! Windows source preparation must not depend on Debian validation. A current
//! Debian job permits a snapshot read-only window without starting a second
//! file writer, changing stored defaults, or entering the admin controller.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Access{Closed,ReadOnly,Full}
impl Access{pub const fn can_open(self)->bool{!matches!(self,Self::Closed)}pub const fn allows_mutation(self)->bool{matches!(self,Self::Full)}}
pub const fn tools_visible(mini_page:bool)->bool{mini_page}

// The landing is deliberately inert. Only explicit Debian selection can
// trigger its expensive integrity validation. A job already started is not
// cancelled or duplicated when switching pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub enum View { #[default] Choose, Debian, Diagnostics }
pub const fn should_probe(mini_page:bool,view:View,initial:bool,work_active:bool,update_blocked:bool)->bool {
    mini_page && matches!(view,View::Debian) && initial && !work_active && !update_blocked
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bounds { pub x:i32,pub y:i32,pub w:i32,pub h:i32 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectorLayout {
    pub header:Bounds,
    pub subtitle:Bounds,
    pub rows:[Bounds;3],
    pub buttons:[Bounds;3],
    pub titles:[Bounds;3],
    pub descriptions:[Option<Bounds>;3],
    pub statuses:[Bounds;3],
}
impl SelectorLayout {
    // Shared physical placement for paint and real native buttons. The
    // minimum supported app logical client is about 600 x 400, but cover
    // smaller work areas as well without overlapping the controls.
    pub fn new(left:i32,right:i32,height:i32)->Self {
        let content=(right-left).max(1);
        let width=content.min(800);
        let x=left+(content-width)/2;
        let top=if height<440{56}else if height<560{70}else{95};
        let header=Bounds{x,y:top,w:width,h:32};
        let subtitle=Bounds{x,y:top+32,w:width,h:22};
        let row_y=top+61;
        let gap=8;
        let row_h=((height-36-row_y-2*gap)/3).clamp(38,98);
        // Narrow cards preserve a full-width unobscured status line below
        // the title/button. Long copy beside an equally wide button was
        // otherwise ellipsized before the important readiness/consent text.
        let stacked=width<560 && row_h>=49;
        let button_w=if stacked{(width/3).clamp(82,154)}else{(width/3).clamp(82,195)}.min((width-26).max(1));
        let button_h=if stacked{(row_h-27).clamp(24,30)}else{(row_h-16).clamp(24,42)};
        let rows=std::array::from_fn(|i|Bounds{x,y:row_y+i as i32*(row_h+gap),w:width,h:row_h});
        let buttons=rows.map(|r|Bounds{x:r.x+r.w-button_w-12,y:r.y+if stacked{3}else{(r.h-button_h)/2},w:button_w,h:button_h});
        let titles=std::array::from_fn(|i|{
            let r=rows[i]; let b=buttons[i];
            Bounds{x:r.x+14,y:r.y+if stacked{3}else if r.h>=66{7}else{4},w:(b.x-r.x-24).max(1),h:20}
        });
        let descriptions=std::array::from_fn(|i|{
            let r=rows[i]; let title=titles[i];
            if stacked && r.h>=78 {Some(Bounds{x:r.x+14,y:r.y+36,w:r.w-28,h:17})}
            else if !stacked && r.h>=66 {Some(Bounds{x:title.x,y:title.y+23,w:title.w,h:16})}
            else {None}
        });
        let statuses=std::array::from_fn(|i|{
            let r=rows[i];let title=titles[i];let b=buttons[i];
            if stacked {let y=(r.y+r.h-19).max(b.y+b.h+2);Bounds{x:r.x+14,y,w:r.w-28,h:(r.y+r.h-2-y).max(1)}}
            else {let y=title.y+if descriptions[i].is_some(){41}else{21};Bounds{x:title.x,y,w:title.w,h:(r.y+r.h-2-y).max(1)}}
        });
        Self{header,subtitle,rows,buttons,titles,descriptions,statuses}
    }
}

pub const fn advanced_access(mini_page:bool,managed_update_blocked:bool,work_active:bool,debian_work:bool)->Access{
 if !mini_page||managed_update_blocked{return Access::Closed}
 if !work_active{return Access::Full}
 if debian_work{Access::ReadOnly}else{Access::Closed}
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn landing_never_starts_debian_and_only_explicit_view_can_probe() {
        for mini in [false,true] { for view in [View::Choose,View::Debian,View::Diagnostics] {
            for initial in [false,true] { for work in [false,true] { for update in [false,true] {
                assert_eq!(should_probe(mini,view,initial,work,update),
                    mini&&view==View::Debian&&initial&&!work&&!update);
            }}}
        }}
        assert_eq!(View::default(),View::Choose);
        assert!(advanced_access(true,false,false,false).allows_mutation());
    }
    #[test]
    fn selector_cards_fit_work_area() {
        for width in [250,300,420,600,800,1000,1400] { for height in [320,340,390,435,550,774,1080] {
            let left=120;let right=left+width;let l=SelectorLayout::new(left,right,height);
            assert!(l.header.y+l.header.h<=l.subtitle.y);
            assert!(l.subtitle.y+l.subtitle.h<l.rows[0].y);
            for (r,b) in l.rows.iter().zip(l.buttons.iter()) {
                assert!(r.x>=left && r.x+r.w<=right && r.y+r.h<=height-36);
                assert!(b.x>=r.x && b.y>=r.y && b.x+b.w<=r.x+r.w && b.y+b.h<=r.y+r.h);
                assert!(b.x-r.x>=130,"left text must fit even at narrow widths");
            }
            for i in 0..3{
                let r=l.rows[i];let b=l.buttons[i];let t=l.titles[i];let st=l.statuses[i];
                let inside=|q:Bounds|q.x>=r.x&&q.y>=r.y&&q.w>0&&q.h>0&&q.x+q.w<=r.x+r.w&&q.y+q.h<=r.y+r.h;
                let overlap=|a:Bounds,b:Bounds|a.x<b.x+b.w&&b.x<a.x+a.w&&a.y<b.y+b.h&&b.y<a.y+a.h;
                assert!(inside(t)&&inside(st)&&!overlap(t,b)&&!overlap(st,b)&&!overlap(t,st),"{width}×{height}: {r:?} {b:?} {t:?} {st:?}");
                if let Some(d)=l.descriptions[i]{assert!(inside(d)&&!overlap(d,b)&&!overlap(d,t)&&!overlap(d,st));}
                if width<560 && r.h>=49 {assert_eq!(st.w,r.w-28);assert!(st.y>=b.y+b.h+2);}
            }
            assert!(l.rows.windows(2).all(|a|a[0].y+a[0].h<a[1].y));
        }}
    }
    #[test]
    fn windows_preflight_independent_of_debian_work() {
        for mini in [false, true] {
            for update in [false, true] {
                for work in [false, true] {
                    for debian in [false, true] {
                        let a = advanced_access(mini, update, work, debian);
                        assert_eq!(tools_visible(mini), mini);
                        assert_eq!(a.can_open(), mini && !update && (!work || debian));
                        assert_eq!(a.allows_mutation(), mini && !update && !work);
                        if a == Access::ReadOnly {
                            assert!(mini && !update && work && debian);
                        }
                    }
                }
            }
        }
    }
}
