import { Router } from "express";
import {register,getMe,refreshToken,logOut,logOutAll,logIn,verifyOtp} from "../controllers/auth.controller.js"


const authRouter = Router();
authRouter.post("/register",register)
authRouter.post("/login",logIn);
authRouter.get("/get-me",getMe);
authRouter.get("/refresh-token",refreshToken);
authRouter.get("/logout",logOut);
authRouter.get("/logout-all",logOutAll);
authRouter.post("/verify-otp",verifyOtp);
export default authRouter;
