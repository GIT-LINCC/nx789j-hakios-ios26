# Apply the exact verified net fix of turnip-gmem-mutable-swap.patch + turnip-gmem-memory-side-swap.patch
# to /root/hakios-nx789j/gpu2-work/mesa

# 1. src/freedreno/fdl/fd6_view.cc: view->is_mutable = is_mutable;
p1 = "/root/hakios-nx789j/gpu2-work/mesa/src/freedreno/fdl/fd6_view.cc"
s1 = open(p1).read()
old1 = """   view->ubwc_enabled = ubwc_enabled;
   view->is_mutable = layout->is_mutable;
   view->color_swap = color_swap;"""
new1 = """   view->ubwc_enabled = ubwc_enabled;
   /* Mutability changes how a tiled image's swap is stored (MUTABLEEN above, only set for TILE6_3). A linear image keeps its
    * swap in memory whatever its formats, so it is not mutable for the code that loads and stores it through tile memory
    * (tu_clear_blit.cc and the GMEM input attachments of tu_cmd_buffer.cc take the swap and MUTABLEEN for a mutable view): it
    * swapped the tile's red and blue once more on the way to memory.
    */
   view->is_mutable = is_mutable;
   view->color_swap = color_swap;"""
assert s1.count(old1) == 1, f"old1 count={s1.count(old1)}"
open(p1, "w").write(s1.replace(old1, new1))

# 2. src/freedreno/vulkan/tu_clear_blit.cc: r3d_src_gmem_load & r3d_dst_gmem
p2 = "/root/hakios-nx789j/gpu2-work/mesa/src/freedreno/vulkan/tu_clear_blit.cc"
s2 = open(p2).read()

old2a = """r3d_src_gmem_load(struct tu_cmd_buffer *cmd,
                  struct tu_cs *cs,
                  const struct tu_image_view *iview,
                  uint32_t layer)
{
   r3d_src_load<CHIP>(cmd, cs, iview, layer, VK_FILTER_NEAREST, true);
}"""
new2a = """r3d_src_gmem_load(struct tu_cmd_buffer *cmd,
                  struct tu_cs *cs,
                  const struct tu_image_view *iview,
                  uint32_t layer)
{
   /* The memory side keeps the image's own swap (measured via swaptest4); a mutable tiled view's stays as upstream. */
   r3d_src_load<CHIP>(cmd, cs, iview, layer, VK_FILTER_NEAREST, iview->view.is_mutable);
}"""
assert s2.count(old2a) == 1, f"old2a count={s2.count(old2a)}"
s2 = s2.replace(old2a, new2a)

old2b = """   } else {
      RB_MRT_BUF_INFO = iview->view.RB_MRT_BUF_INFO;
      gmem_offset = tu_attachment_gmem_offset(cmd, att, layer);
   }"""
new2b = """   } else {
      RB_MRT_BUF_INFO = iview->view.RB_MRT_BUF_INFO;
      gmem_offset = tu_attachment_gmem_offset(cmd, att, layer);
      /* Tile memory holds colour in shader order for non-mutable (including linear) attachments. */
      if (!iview->view.is_mutable) {
         RB_MRT_BUF_INFO = (RB_MRT_BUF_INFO & ~A6XX_RB_MRT_BUF_INFO_COLOR_SWAP__MASK) |
                           A6XX_RB_MRT_BUF_INFO_COLOR_SWAP(WZYX);
      }
   }"""
assert s2.count(old2b) == 1, f"old2b count={s2.count(old2b)}"
s2 = s2.replace(old2b, new2b)

open(p2, "w").write(s2)
print("PATCHED SUCCESSFULLY!")
